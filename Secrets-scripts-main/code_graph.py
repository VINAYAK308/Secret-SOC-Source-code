"""
code_graph.py — Near-Sourcegraph-speed secret context analysis.

Speed stack (each with graceful fallback):
  • rustworkx   — Rust-backed graph (10× vs NetworkX)
  • tree-sitter  — C AST parser for .py/.js/.ts (replaces regex)
  • google-re2   — C++ RE2 engine for other languages
  • orjson       — Rust JSON (5-10× vs stdlib)
  • lz4          — Fastest compression for persistent index
  • ProcessPoolExecutor — True multi-core (GIL-free per process)
  • Persistent + incremental index (Sourcegraph SCIP-style)
"""

import os
import sys
import argparse
import pickle
import logging
from concurrent.futures import ProcessPoolExecutor

# ── Optional fast libs (all with fallbacks) ───────────────────────────────────

try:
    import orjson
    def _json_loads(s):       return orjson.loads(s)
    def _json_dumps(d, ind):  return orjson.dumps(d, option=orjson.OPT_INDENT_2).decode()
    _JSON_ENGINE = "orjson (Rust)"
except ImportError:
    import json
    def _json_loads(s):       return json.loads(s)
    def _json_dumps(d, ind):  return json.dumps(d, indent=ind)
    _JSON_ENGINE = "stdlib json"

try:
    import lz4.frame as _lz4
    def _compress(b):   return _lz4.compress(b)
    def _decompress(b): return _lz4.decompress(b)
    _LZ4 = True
except ImportError:
    import zlib
    def _compress(b):   return zlib.compress(b, level=1)
    def _decompress(b): return zlib.decompress(b)
    _LZ4 = False

try:
    import re2 as _re
    _RE_ENGINE = "google-re2 (C++)"
except ImportError:
    import re as _re
    _RE_ENGINE = "stdlib re"

# ── Logging ───────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────

# Note: _ASSIGN_PAT uses \2 backreference — valid in stdlib re but NOT in RE2.
# Worker processes use _SIMPLE_PAT (RE2-compatible) for regex-fallback languages.
# _ASSIGN_PAT is only used in the main process via stdlib re.
_ASSIGN_PAT    = r"\s*(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['\"])(.+?)\2"
_SIMPLE_PAT    = r"\s*(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*="
_IDENT_PAT     = r"\b[A-Za-z_][A-Za-z0-9_]*\b"
_MAX_SIZE      = 10 * 1024 * 1024
_SKIP          = ("#", "//", "/*", "*", "--")

# ── Source code extensions (tree-sitter AST or regex fallback) ────────────────
_EXTENSIONS = (
    # Web / scripting
    ".py", ".js", ".mjs", ".ts", ".tsx",
    # JVM
    ".java", ".kt", ".scala",
    # Systems
    ".go", ".rs", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp",
    # .NET
    ".cs",
    # Scripting
    ".rb", ".php", ".sh", ".bash", ".zsh",
)

# ── Config / secret-bearing file names and extensions ─────────────────────────
_CONFIG_EXTS   = (".env", ".yaml", ".yml", ".properties", ".ini", ".toml", ".xml")
_CONFIG_NAMES  = {"dockerfile", ".env", "docker-compose.yml", "docker-compose.yaml"}

_IGNORE_DIRS   = {"venv", "node_modules", ".git", "__pycache__", "dist", "build"}
_INDEX_FILE    = ".codegraph_index.pkl"
_INDEX_VER     = 6  # bumped: scope-aware variable names

# ── Tree-sitter AST query strings per language ───────────────────────────────
# Each query captures variable/constant definitions as capture name "@n".
# Identifier nodes for usage tracking are captured via _TS_ID ("@id").

_TS_DEF = {
    # ── Web / Scripting ───────────────────────────────────────────────────────
    ".py":   "(assignment left: (identifier) @n) "
             "(augmented_assignment left: (identifier) @n) "
             "(named_expression name: (identifier) @n)",
    ".js":   "(variable_declarator name: (identifier) @n) "
             "(assignment_expression left: (identifier) @n)",
    ".mjs":  "(variable_declarator name: (identifier) @n) "
             "(assignment_expression left: (identifier) @n)",
    ".ts":   "(variable_declarator name: (identifier) @n) "
             "(assignment_expression left: (identifier) @n)",
    ".tsx":  "(variable_declarator name: (identifier) @n) "
             "(assignment_expression left: (identifier) @n)",
    # ── JVM ───────────────────────────────────────────────────────────────────
    ".java": "(variable_declarator name: (identifier) @n)",
    # ── Systems ───────────────────────────────────────────────────────────────
    ".go":   "(short_var_declaration left: (expression_list (identifier) @n)) "
             "(var_spec name: (identifier) @n) "
             "(const_spec name: (identifier) @n)",
    ".rs":   "(let_declaration pattern: (identifier) @n) "
             "(const_item name: (identifier) @n) "
             "(static_item name: (identifier) @n)",
    ".c":    "(init_declarator declarator: (identifier) @n)",
    ".h":    "(init_declarator declarator: (identifier) @n)",
    ".cpp":  "(init_declarator declarator: (identifier) @n)",
    ".cc":   "(init_declarator declarator: (identifier) @n)",
    ".cxx":  "(init_declarator declarator: (identifier) @n)",
    ".hpp":  "(init_declarator declarator: (identifier) @n)",
    # ── .NET ──────────────────────────────────────────────────────────────────
    ".cs":   "(variable_declarator (identifier) @n)",
    # ── Scripting ─────────────────────────────────────────────────────────────
    ".rb":   "(assignment left: (identifier) @n) "
             "(assignment left: (constant) @n)",
    ".php":  "(assignment_expression left: (variable_name (name) @n))",
    ".sh":   "(variable_assignment name: (variable_name) @n)",
    ".bash": "(variable_assignment name: (variable_name) @n)",
    ".zsh":  "(variable_assignment name: (variable_name) @n)",
}
_TS_ID = "(identifier) @id"

# ── Scope-bearing AST node types per language ─────────────────────────────────
# These are tree-sitter node types that introduce a new variable scope.
# Used to walk up from a variable node and find its enclosing function/method.

_SCOPE_NODES = {
    ".py":   ("function_definition", "class_definition"),
    ".js":   ("function_declaration", "function", "arrow_function",
              "method_definition", "class_declaration"),
    ".mjs":  ("function_declaration", "function", "arrow_function",
              "method_definition", "class_declaration"),
    ".ts":   ("function_declaration", "function", "arrow_function",
              "method_definition", "class_declaration"),
    ".tsx":  ("function_declaration", "function", "arrow_function",
              "method_definition", "class_declaration"),
    ".java": ("method_declaration", "constructor_declaration",
              "class_declaration"),
    ".go":   ("function_declaration", "method_declaration",
              "func_literal"),
    ".rs":   ("function_item", "impl_item", "closure_expression"),
    ".c":    ("function_definition",),
    ".h":    ("function_definition",),
    ".cpp":  ("function_definition",),
    ".cc":   ("function_definition",),
    ".cxx":  ("function_definition",),
    ".hpp":  ("function_definition",),
    ".cs":   ("method_declaration", "constructor_declaration",
              "class_declaration"),
    ".rb":   ("method", "singleton_method", "class", "module"),
    ".php":  ("function_definition", "method_declaration",
              "class_declaration"),
    ".sh":   ("function_definition",),
    ".bash": ("function_definition",),
    ".zsh":  ("function_definition",),
}

# ── AST node child field names that hold the function/method name ─────────────
_SCOPE_NAME_FIELDS = ("name", "declarator")


def _get_enclosing_scope(node, ext: str) -> str:
    """
    Walk up the tree-sitter AST from `node` and return a '::'-joined
    scope chain for the nearest enclosing function/method/class.

    Returns "<module>" for module-level (no enclosing scope).
    Examples:
        - Module-level variable  → "<module>"
        - Inside func_a          → "func_a"
        - Inside MyClass.method  → "MyClass::method"   (Python)
        - Nested function        → "outer::inner"
    """
    scope_types = _SCOPE_NODES.get(ext, ())
    if not scope_types:
        return "<module>"

    parts = []
    cur = node.parent
    while cur is not None:
        if cur.type in scope_types:
            name_node = None
            for field in _SCOPE_NAME_FIELDS:
                name_node = cur.child_by_field_name(field)
                if name_node is not None:
                    break
            if name_node is not None:
                parts.append(name_node.text.decode("utf-8", errors="ignore"))
            else:
                parts.append(f"<anon@{cur.start_point[0]+1}>")
        cur = cur.parent

    if not parts:
        return "<module>"
    parts.reverse()
    return "::".join(parts)

# ── Process-local tree-sitter caches (fresh per OS process, no pickling) ──────

_TS_PARSERS: dict = {}
_TS_QUERIES: dict = {}


def _ts_parser(ext: str):
    """
    Return a cached tree-sitter Parser for `ext`, or None if unavailable.
    Each OS worker process maintains its own cache (no pickling needed).
    Supports 15+ production languages via dedicated tree-sitter grammars.
    """
    if ext in _TS_PARSERS:
        return _TS_PARSERS[ext]
    try:
        from tree_sitter import Language, Parser, Query
        # ── Web / Scripting ───────────────────────────────────────────────────
        if ext == ".py":
            import tree_sitter_python as m;      lang = Language(m.language())
        elif ext in (".js", ".mjs"):
            import tree_sitter_javascript as m;  lang = Language(m.language())
        elif ext in (".ts", ".tsx"):
            import tree_sitter_typescript as m;  lang = Language(m.language_typescript())
        # ── JVM ───────────────────────────────────────────────────────────────
        elif ext == ".java":
            import tree_sitter_java as m;        lang = Language(m.language())
        # ── Systems ───────────────────────────────────────────────────────────
        elif ext == ".go":
            import tree_sitter_go as m;          lang = Language(m.language())
        elif ext == ".rs":
            import tree_sitter_rust as m;        lang = Language(m.language())
        elif ext in (".c", ".h"):
            import tree_sitter_c as m;           lang = Language(m.language())
        elif ext in (".cpp", ".cc", ".cxx", ".hpp"):
            import tree_sitter_cpp as m;         lang = Language(m.language())
        # ── .NET ──────────────────────────────────────────────────────────────
        elif ext == ".cs":
            import tree_sitter_c_sharp as m;     lang = Language(m.language())
        # ── Scripting ─────────────────────────────────────────────────────────
        elif ext == ".rb":
            import tree_sitter_ruby as m;        lang = Language(m.language())
        elif ext == ".php":
            import tree_sitter_php as m;         lang = Language(m.language_php())
        elif ext in (".sh", ".bash", ".zsh"):
            import tree_sitter_bash as m;        lang = Language(m.language())
        else:
            _TS_PARSERS[ext] = None; return None

        p = Parser(lang)
        _TS_PARSERS[ext] = p
        def_str = _TS_DEF.get(ext)
        if def_str:
            # Use language-specific identifier query if available, else fallback
            id_str = _TS_ID if ext not in (".sh", ".bash", ".zsh") else "(variable_name) @id"
            try:
                _TS_QUERIES[ext] = (Query(lang, def_str), Query(lang, id_str))
            except Exception:
                # Query may fail for certain grammar versions — fall through to regex
                _TS_PARSERS[ext] = None; return None
        else:
            _TS_PARSERS[ext] = None; return None
        return p
    except Exception:
        _TS_PARSERS[ext] = None
        return None


def _parse_config(file_path: str, lines: list):
    """
    Extract key=value definitions from config/environment files.
    Handles: .env, .properties, .ini, .toml, .yaml/.yml, .xml, Dockerfile.
    Returns (definitions, usages) where usages is always empty for config files.
    """
    import re as _rec
    fname = os.path.basename(file_path).lower()
    ext   = os.path.splitext(file_path)[1].lower()
    defs  = []

    if fname == "dockerfile" or "dockerfile" in fname:
        # ENV KEY=value  or  ARG KEY=value  or  ENV KEY value
        pat = _rec.compile(
            r"^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)", _rec.IGNORECASE
        )
        for i, line in enumerate(lines):
            m = pat.match(line)
            if m:
                defs.append((m.group(1), i + 1))

    elif ext in (".env", ".properties", ".ini"):
        # KEY=value  or  key: value  (skip comments)
        pat = _rec.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.]*?)\s*[=:]")
        for i, line in enumerate(lines):
            s = line.strip()
            if not s or s.startswith(("#", "!", ";")):
                continue
            m = pat.match(line)
            if m:
                defs.append((m.group(1).replace(".", "_"), i + 1))

    elif ext == ".toml":
        # key = "value"  (TOML assignment)
        pat = _rec.compile(r"^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*=")
        for i, line in enumerate(lines):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = pat.match(line)
            if m:
                defs.append((m.group(1).replace("-", "_"), i + 1))

    elif ext in (".yaml", ".yml"):
        # top-level and nested keys (indented key: value)
        pat = _rec.compile(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*:(?!:)")
        for i, line in enumerate(lines):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = pat.match(line)
            if m:
                defs.append((m.group(2), i + 1))

    elif ext == ".xml":
        # <key>value</key>  and  name="key"
        tag_pat  = _rec.compile(r"<([A-Za-z_][A-Za-z0-9_.-]*)>")
        attr_pat = _rec.compile(r'name=["\']([A-Za-z_][A-Za-z0-9_]*)["\']')
        for i, line in enumerate(lines):
            for m in tag_pat.finditer(line):
                defs.append((m.group(1).replace("-", "_"), i + 1))
            for m in attr_pat.finditer(line):
                defs.append((m.group(1), i + 1))

    return defs, []


def _caps(query, root):
    """Normalize tree-sitter captures across API versions."""
    try:
        from tree_sitter import QueryCursor
        cursor = QueryCursor(query)
        raw = cursor.captures(root)
    except (ImportError, TypeError):
        raw = query.captures(root)
    if isinstance(raw, dict):
        return [(n, name) for name, nodes in raw.items() for n in nodes]
    return raw  # already list of (node, name)


# ── Module-level parse worker (picklable for ProcessPoolExecutor) ─────────────

def _scoped_name(scope: str, bare: str) -> str:
    """Build a scope-qualified variable key for the graph.

    Module-level variables keep their bare name so that cross-file
    references (e.g. imports, module.exports) continue to match.
    Local variables get prefixed: ``func_a::x``.
    """
    if scope == "<module>":
        return bare
    return f"{scope}::{bare}"


def _parse_file_worker(file_path: str):
    """
    Runs in an isolated OS process — true CPU parallelism, GIL-free.

    Routing:
      • .env / .yaml / .properties / Dockerfile / .toml / .xml
                              → _parse_config (key=value extractor)
      • .py / .js / .ts / .java / .go / .rs / .c / .cpp / .cs / .rb / .php / .sh
                              → tree-sitter AST (language-aware, fast)
      • everything else      → google-re2 / stdlib regex fallback

    Returns: (file_path, lines, definitions, usages, scope_map)

    ``scope_map`` maps (bare_name, line) → scoped_name for every definition.
    Config/regex paths return an empty scope_map (module-level names only).
    """
    try:
        if os.path.getsize(file_path) > _MAX_SIZE:
            return file_path, [], [], [], {}

        with open(file_path, "rb") as fh:
            raw = fh.read()

        ext   = os.path.splitext(file_path)[1].lower()
        fname = os.path.basename(file_path).lower()

        # ── Config file path (.env / .yaml / Dockerfile / .toml / .xml) ──────
        if ext in _CONFIG_EXTS or fname in _CONFIG_NAMES:
            lines = raw.decode("utf-8", errors="ignore").splitlines(keepends=True)
            defs, usgs = _parse_config(file_path, lines)
            return file_path, lines, defs, usgs, {}

        # ── Tree-sitter AST path (15+ languages) ─────────────────────────────
        parser = _ts_parser(ext)
        if parser is not None:
            try:
                tree  = parser.parse(raw)
                lines = raw.decode("utf-8", errors="ignore").splitlines(keepends=True)
                def_q, id_q = _TS_QUERIES[ext]

                definitions, def_set = [], set()
                scope_map = {}
                local_defs_by_scope = {}
                for node, cap in _caps(def_q, tree.root_node):
                    if cap == "n":
                        bare  = node.text.decode("utf-8", errors="ignore")
                        ln    = node.start_point[0] + 1
                        scope = _get_enclosing_scope(node, ext)
                        sname = _scoped_name(scope, bare)
                        definitions.append((sname, ln))
                        def_set.add((bare, ln))
                        scope_map[(bare, ln)] = sname
                        local_defs_by_scope.setdefault(scope, set()).add(bare)

                usages = []
                for node, cap in _caps(id_q, tree.root_node):
                    if cap == "id":
                        bare = node.text.decode("utf-8", errors="ignore")
                        ln   = node.start_point[0] + 1
                        if (bare, ln) not in def_set:
                            scope = _get_enclosing_scope(node, ext)
                            if bare in local_defs_by_scope.get(scope, set()):
                                usages.append((_scoped_name(scope, bare), ln))
                            else:
                                usages.append((bare, ln))

                return file_path, lines, definitions, usages, scope_map
            except Exception:
                pass  # fall through to regex

        # ── Regex path (other languages) ──────────────────────────────────────
        # Regex fallback uses only RE2-compatible patterns (_SIMPLE_PAT, no backrefs)
        # No scope awareness — regex cannot determine enclosing function.
        try:
            import re2 as _re_w
        except ImportError:
            import re as _re_w

        lines = raw.decode("utf-8", errors="ignore").splitlines(keepends=True)
        s_pat = _re_w.compile(_SIMPLE_PAT)
        i_pat = _re_w.compile(_IDENT_PAT)
        defs, usgs = [], []

        for i, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(_SKIP):
                continue
            ln, dv = i + 1, None
            if "=" in stripped:
                m = s_pat.match(stripped)
                if m:
                    dv = m.group(1); defs.append((dv, ln))
            for tok in i_pat.findall(line):
                if tok != dv:
                    usgs.append((tok, ln))

        return file_path, lines, defs, usgs, {}

    except Exception:
        return file_path, [], [], [], {}


# ── Graph adapter (rustworkx with NetworkX fallback) ──────────────────────────

class _Graph:
    """
    Unified DiGraph API over rustworkx (Rust) or NetworkX.
    Serialisation is library-agnostic (plain node/edge lists).
    """
    def __init__(self):
        try:
            import rustworkx as rx
            self._g   = rx.PyDiGraph()
            self._n2i: dict[str, int] = {}
            self._rx  = True
        except ImportError:
            import networkx as nx
            self._g  = nx.DiGraph()
            self._rx = False

    # ── Node ops ──────────────────────────────────────────────────────────────

    def _idx(self, key: str) -> int:
        if key not in self._n2i:
            self._n2i[key] = self._g.add_node({"key": key})
        return self._n2i[key]

    def has_node(self, key: str) -> bool:
        return key in self._n2i if self._rx else self._g.has_node(key)

    def ensure_node(self, key: str):
        if self._rx:
            self._idx(key)
        elif not self._g.has_node(key):
            self._g.add_node(key)

    def remove_node(self, key: str):
        if self._rx:
            idx = self._n2i.pop(key, None)
            if idx is not None:
                self._g.remove_node(idx)
        else:
            if self._g.has_node(key):
                self._g.remove_node(key)

    # ── Edge ops ──────────────────────────────────────────────────────────────

    def get_edge(self, src: str, dst: str):
        """Return edge data dict or None."""
        if self._rx:
            si, di = self._n2i.get(src), self._n2i.get(dst)
            if si is None or di is None:
                return None
            try:
                return self._g.get_edge_data(si, di)
            except Exception:
                return None
        return self._g.get_edge_data(src, dst)  # NetworkX returns None if missing

    def add_edge(self, src: str, dst: str, data: dict):
        if self._rx:
            si, di = self._idx(src), self._idx(dst)
            self._g.add_edge(si, di, data)
        else:
            self._g.add_edge(src, dst, **data)

    def remove_edge(self, src: str, dst: str):
        if self._rx:
            si, di = self._n2i.get(src), self._n2i.get(dst)
            if si is not None and di is not None:
                try:
                    self._g.remove_edge(si, di)
                except Exception:
                    pass
        else:
            if self._g.has_edge(src, dst):
                self._g.remove_edge(src, dst)

    def in_edges(self, key: str):
        """Yield (src_key, edge_data) for all edges INTO key."""
        if self._rx:
            idx = self._n2i.get(key)
            if idx is None:
                return
            for si, _, data in self._g.in_edges(idx):
                yield self._g[si]["key"], data
        else:
            for u, _, data in self._g.in_edges(key, data=True):
                yield u, data

    def out_edges(self, key: str):
        """Yield (dst_key, edge_data) for all edges OUT of key."""
        if self._rx:
            idx = self._n2i.get(key)
            if idx is None:
                return
            for _, di, data in self._g.out_edges(idx):
                yield self._g[di]["key"], data
        else:
            for _, v, data in self._g.out_edges(key, data=True):
                yield v, data

    def stats(self):
        if self._rx:
            return self._g.num_nodes(), self._g.num_edges()
        return self._g.number_of_nodes(), self._g.number_of_edges()

    # ── Serialisation (library-agnostic) ──────────────────────────────────────

    def to_dict(self) -> dict:
        nodes, edges = [], []
        if self._rx:
            for idx in self._g.node_indices():
                nodes.append(self._g[idx])
            for si, di, data in self._g.weighted_edge_list():
                edges.append((self._g[si]["key"], self._g[di]["key"], data))
        else:
            for n, attrs in self._g.nodes(data=True):
                nodes.append({"key": n, **attrs})
            for u, v, data in self._g.edges(data=True):
                edges.append((u, v, dict(data)))
        return {"nodes": nodes, "edges": edges}

    @classmethod
    def from_dict(cls, d: dict) -> "_Graph":
        g = cls()
        for nd in d["nodes"]:
            g.ensure_node(nd["key"])
        for src, dst, data in d["edges"]:
            g.add_edge(src, dst, data)
        return g


# ── CodeGraph ─────────────────────────────────────────────────────────────────

class CodeGraph:

    def __init__(self, workers: int = None):
        self._graph        = _Graph()
        self.defined_vars: set  = set()
        self.file_cache:   dict = {}
        self._file_mtimes: dict = {}
        self._file_to_vars: dict = {}
        # (file_path, bare_name, line) → scoped graph key (e.g. func_a::x)
        self._scope_map:   dict = {}

        # Main process: use stdlib re for _ASSIGN_PAT (supports \2 backreference)
        import re as _stdlib_re
        self.assignment_pattern        = _stdlib_re.compile(_ASSIGN_PAT)
        self.simple_assignment_pattern = _stdlib_re.compile(_SIMPLE_PAT)

        self.workers = workers or min(16, os.cpu_count() or 1)

    # ── Graph ops ─────────────────────────────────────────────────────────────

    def add_definition(self, name: str, fp: str, ln: int):
        self._graph.ensure_node(fp)
        if not self._graph.get_edge(fp, name):
            self._graph.add_edge(fp, name, {"relation": "defines", "line": ln})
        self.defined_vars.add(name)
        self._file_to_vars.setdefault(fp, set()).add(name)

    def add_usage(self, var: str, fp: str, ln: int):
        ed = self._graph.get_edge(var, fp)
        if ed is not None:
            if ln not in ed.get("lines", []):
                ed.setdefault("lines", []).append(ln)
        else:
            self._graph.add_edge(var, fp, {"relation": "used_in", "lines": [ln]})

    # ── Incremental removal ───────────────────────────────────────────────────

    def _remove_file(self, fp: str):
        for var in list(self._file_to_vars.pop(fp, set())):
            self._graph.remove_edge(fp, var)
            still = any(
                True for _, d in self._graph.in_edges(var)
                if d.get("relation") == "defines"
            )
            if not still:
                self.defined_vars.discard(var)
                self._graph.remove_node(var)
        if self._graph.has_node(fp):
            self._graph.remove_node(fp)
        self.file_cache.pop(fp, None)
        self._file_mtimes.pop(fp, None)
        stale = [k for k in self._scope_map if k[0] == fp]
        for k in stale:
            del self._scope_map[k]

    # ── File cache ────────────────────────────────────────────────────────────

    def _get_lines(self, fp: str):
        if fp not in self.file_cache:
            try:
                with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                    self.file_cache[fp] = fh.readlines()
            except OSError:
                self.file_cache[fp] = []
        return self.file_cache[fp]

    def get_code_window(self, fp: str, ln: int, window: int = 5):
        lines = self._get_lines(fp)
        if not lines:
            return []
        s = max(0, ln - window - 1)
        e = min(len(lines), ln + window)
        return [lines[i].rstrip("\n") for i in range(s, e)]

    # ── Persistent index ──────────────────────────────────────────────────────

    def _save_index(self, repo_path: str):
        payload = {
            "ver":          _INDEX_VER,
            "graph":        self._graph.to_dict(),
            "defined_vars": self.defined_vars,
            "file_mtimes":  self._file_mtimes,
            "file_to_vars": self._file_to_vars,
            "scope_map":    self._scope_map,
        }
        path = os.path.join(repo_path, _INDEX_FILE)
        try:
            compressed = _compress(pickle.dumps(payload, protocol=pickle.HIGHEST_PROTOCOL))
            with open(path, "wb") as fh:
                fh.write(compressed)
            log.info("Index saved → %s  (%s)", path, "lz4" if _LZ4 else "zlib")
        except OSError as e:
            log.warning("Could not save index: %s", e)

    def _load_index(self, repo_path: str) -> bool:
        path = os.path.join(repo_path, _INDEX_FILE)
        if not os.path.exists(path):
            return False
        try:
            with open(path, "rb") as fh:
                payload = pickle.loads(_decompress(fh.read()))
            if payload.get("ver") != _INDEX_VER:
                log.info("Index version changed — full rebuild")
                return False
            self._graph        = _Graph.from_dict(payload["graph"])
            self.defined_vars  = payload["defined_vars"]
            self._file_mtimes  = payload["file_mtimes"]
            self._file_to_vars = payload["file_to_vars"]
            self._scope_map    = payload.get("scope_map", {})
            n, e = self._graph.stats()
            log.info("Index loaded — %d nodes  %d edges", n, e)
            return True
        except Exception as exc:
            log.warning("Corrupt index (%s) — full rebuild", exc)
            return False

    # ── Build ─────────────────────────────────────────────────────────────────

    def _collect(self, repo_path: str):
        """Return all source + config files worth indexing under repo_path."""
        paths = []
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in _IGNORE_DIRS]
            for f in files:
                fp = os.path.join(root, f)
                fname = f.lower()
                ext   = os.path.splitext(f)[1].lower()
                if ext in _EXTENSIONS or ext in _CONFIG_EXTS or fname in _CONFIG_NAMES:
                    paths.append(fp)
        return paths

    def build(self, repo_path: str, force: bool = False):
        """
        Sourcegraph-style 3-phase incremental build:
          Phase 1 — ProcessPoolExecutor AST/regex parse (GIL-free, true parallel)
          Phase 2 — Register all definitions (builds complete defined_vars)
          Phase 3 — Register usages against complete defined_vars
        Incremental: only re-parses new/modified/deleted files.
        Index persisted with lz4-compressed pickle.
        """
        log.info("Engines — graph: %s  json: %s  regex: %s  lz4: %s",
                 "rustworkx" if self._graph._rx else "networkx",
                 _JSON_ENGINE, _RE_ENGINE, _LZ4)
        log.info("Workers  — %d processes", self.workers)

        all_files = self._collect(repo_path)
        cur_mtimes = {}
        for fp in all_files:
            try:
                cur_mtimes[fp] = os.path.getmtime(fp)
            except OSError:
                pass

        loaded = False if force else self._load_index(repo_path)

        if loaded:
            known    = set(self._file_mtimes)
            current  = set(cur_mtimes)
            deleted  = known - current
            new      = current - known
            modified = {fp for fp in known & current
                        if cur_mtimes[fp] != self._file_mtimes[fp]}
            to_parse = new | modified
            for fp in deleted | modified:
                self._remove_file(fp)
            if not to_parse:
                log.info("✔ Index up-to-date — 0 files changed")
                return
            log.info("Incremental — new:%d  modified:%d  deleted:%d",
                     len(new), len(modified), len(deleted))
        else:
            to_parse = set(cur_mtimes)
            log.info("Full build — %d files", len(to_parse))

        file_list = list(to_parse)
        if not file_list:
            return

        # Phase 1: parallel parse (ProcessPoolExecutor → GIL-free)
        chunk = max(1, len(file_list) // (self.workers * 4))
        parsed = []
        with ProcessPoolExecutor(max_workers=self.workers) as pool:
            for r in pool.map(_parse_file_worker, file_list, chunksize=chunk):
                parsed.append(r)

        # Phase 2: register definitions + merge scope maps
        for fp, lines, defs, _, smap in parsed:
            self.file_cache[fp]   = lines
            self._file_mtimes[fp] = cur_mtimes.get(fp, 0)
            self._graph.ensure_node(fp)
            for name, ln in defs:
                self.add_definition(name, fp, ln)
            for (bare, line), scoped in smap.items():
                self._scope_map[(fp, bare, line)] = scoped

        # Phase 3: register usages (names are scope-qualified by _parse_file_worker)
        for fp, _, defs, usages, _ in parsed:
            local_def_set = set(defs)
            for tok, ln in usages:
                if (tok, ln) not in local_def_set and tok in self.defined_vars:
                    self.add_usage(tok, fp, ln)

        n, e = self._graph.stats()
        log.info("Graph ready — %d nodes  %d edges", n, e)
        self._save_index(repo_path)

    # ── Context retrieval (O(degree), not O(E)) ───────────────────────────────

    def get_context(self, var: str,
                    def_file: str = None, def_line: int = None) -> dict:
        """
        Return context for `var`, optionally scoped to a specific definition
        site (def_file + def_line).  When supplied, `defined_in` is filtered
        to only the entry whose file matches `def_file` AND whose line matches
        `def_line`, so two secrets that reference the same variable name on
        different lines each get their own independent JSON object.

        `used_in` includes ALL occurrences of the variable name across the
        codebase EXCEPT the secret's own definition line (def_line), which is
        already captured in `defined_in`.
        """
        ctx = {"defined_in": [], "used_in": []}
        for src, data in self._graph.in_edges(var):
            if data.get("relation") == "defines":
                edge_line = data.get("line", 0)
                # When a specific definition site is requested, skip others.
                if def_file is not None and src != def_file:
                    continue
                if def_line is not None and edge_line != def_line:
                    continue
                ctx["defined_in"].append({
                    "file":         src,
                    "code_snippet": self.get_code_window(src, edge_line, 5),
                })
        for dst, data in self._graph.out_edges(var):
            if data.get("relation") == "used_in":
                real_lines, real_snippets = [], []
                for ln in data.get("lines", []):
                    # Skip the secret's own definition line — it's already in defined_in.
                    if def_line is not None and dst == def_file and ln == def_line:
                        continue
                    code = (self.get_code_window(dst, ln, 0) or [""])[0]
                    real_lines.append(ln)
                    real_snippets.append({"line": ln, "code": code})
                if real_lines:
                    ctx["used_in"].append({
                        "file":         dst,
                        "lines":        real_lines,
                        "code_snippet": real_snippets,
                    })
        return ctx

    def search_literal(self, value: str,
                       def_file: str = None, def_line: int = None) -> list:
        """
        Grep ALL indexed files for the **exact** literal secret value string.

        Uses word-boundary assertions so that 'AKIAIOSFODNN7EXAMPLE' does NOT
        match inside 'AKIAIOSFODNN7EXAMPLE3' — they are different secrets.

        Returns a list of {file, lines, code_snippet} objects for every line
        that contains the exact value — excluding the secret's own definition line.
        This catches copy-pasted secret strings that don't use the variable name.
        """
        if not value:
            return []
        import re as _stdlib_re
        # Build a pattern that matches the exact value surrounded by
        # non-alphanumeric boundaries (quotes, spaces, EOL, etc.).
        escaped = _stdlib_re.escape(value)
        pattern = _stdlib_re.compile(
            r'(?<![A-Za-z0-9_])' + escaped + r'(?![A-Za-z0-9_])'
        )
        results = []
        for fp, lines in self.file_cache.items():
            matches_lines, matches_snippets = [], []
            for i, raw in enumerate(lines):
                ln = i + 1
                # Always skip the definition line itself.
                if fp == def_file and ln == def_line:
                    continue
                if pattern.search(raw):
                    matches_lines.append(ln)
                    matches_snippets.append({"line": ln, "code": raw.rstrip("\n")})
            if matches_lines:
                results.append({
                    "file":         fp,
                    "lines":        matches_lines,
                    "code_snippet": matches_snippets,
                })
        return results


# ── Secret handling ───────────────────────────────────────────────────────────

def load_secrets(path: str) -> list:
    """Load findings list from JSON array or {\"results\": [...]} wrapper."""
    try:
        with open(path, "rb") as fh:
            data = _json_loads(fh.read())
    except FileNotFoundError:
        log.error("Secrets file not found: %s", path); sys.exit(1)
    except Exception as e:
        log.error("Cannot parse secrets file: %s", e); sys.exit(1)

    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        return data["results"]
    log.error("Secrets file must be a JSON array or object with 'results' list: %s", path)
    sys.exit(1)


def line_only_context(cg: "CodeGraph", def_file: str, def_line: int) -> dict:
    """Fallback context for config/INI secrets that lack assignable variable names."""
    if not def_file or not def_line:
        return {"defined_in": [], "used_in": []}
    snippets = cg.get_code_window(def_file, def_line, 2)
    if not snippets:
        return {"defined_in": [], "used_in": []}
    return {
        "defined_in": [{"file": def_file, "code_snippet": snippets}],
        "used_in": [],
    }


def extract_var_and_value(secret: dict, file_cache: dict,
                          full_pattern, simple_pattern) -> tuple:
    """
    Return (variable_name, secret_value) from the secret's definition line.

    Tries `full_pattern` first (captures the literal value in group 3).
    Falls back to `simple_pattern` for variable name only (value = None).
    """
    fp      = secret.get("file")
    line_no = secret.get("line")
    if not fp or not line_no:
        return None, None

    lines = file_cache.get(fp)
    if lines is None:
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                lines = fh.readlines()
        except (OSError, TypeError):
            return None, None
    if line_no and 0 < line_no <= len(lines):
        raw_line = lines[line_no - 1]
        m = full_pattern.match(raw_line)
        if m:
            return m.group(1), m.group(3)   # (name, value)
        m2 = simple_pattern.match(raw_line)
        if m2:
            return m2.group(1), None         # (name, value unknown)
    return None, None


# ── Analysis ──────────────────────────────────────────────────────────────────

def analyze(repo_path: str, secrets_path: str,
            workers: int = None, force: bool = False) -> list:
    cg = CodeGraph(workers=workers)
    log.info("Building code graph → %s", repo_path)
    cg.build(repo_path, force=force)

    secrets = load_secrets(secrets_path)
    results = []
    passthrough = 0
    for s in secrets:
        if not s.get("file") or not s.get("line"):
            log.debug("Skipping secret without file/line: %s", s.get("rule", s))
            continue

        # Try specific-value pattern first, fall back to simple assignment.
        vf = extract_var_and_value(s, cg.file_cache, cg.assignment_pattern,
                                       cg.simple_assignment_pattern)

        var_name  = vf[0] if vf else None
        var_value = vf[1] if vf and len(vf) > 1 else None
        def_file  = s.get("file")
        def_line  = s.get("line")

        # Each secret becomes its own JSON object — never combined with others.
        # Downstream merge expects 1:1 passthrough; preserve fingerprint and
        # other fields from finding_cache split even when AST context is empty.
        r = dict(s)

        if not var_name:
            r["context"] = line_only_context(cg, def_file, def_line)
            results.append(r)
            passthrough += 1
            continue

        # Resolve bare name → scope-qualified graph key (e.g. func_a::x).
        graph_var = var_name
        if def_file and def_line:
            graph_var = cg._scope_map.get(
                (def_file, var_name, def_line), var_name
            )

        if graph_var and graph_var in cg.defined_vars:
            # Pass def_file + def_line so get_context scopes defined_in to
            # exactly this secret's location, not every occurrence of the name.
            r["context"] = cg.get_context(
                graph_var,
                def_file=def_file,
                def_line=def_line,
            )
        else:
            r["context"] = {"defined_in": [], "used_in": []}

        # ── Literal-value search ─────────────────────────────────────────────
        # Also grep ALL indexed files for the raw secret value string.
        # This catches copy-pasted secrets that use a different variable name
        # (e.g. STRIPE_API_KEY in config.js  vs  STRIPE_TEST_KEY in payment.js).
        # Skip short/generic values (< 12 chars) like 'admin', 'root', 'test'
        # which would produce too many false-positive matches.
        if var_value and len(var_value) >= 12:
            literal_hits = cg.search_literal(
                var_value, def_file=def_file, def_line=def_line
            )
            if literal_hits:
                # Build a set of (file, line) pairs already in used_in so we
                # don't duplicate entries that were found via the graph.
                existing = set()
                for u in r["context"]["used_in"]:
                    for ln in u.get("lines", []):
                        existing.add((u["file"], ln))

                for hit in literal_hits:
                    new_lines, new_snippets = [], []
                    for ln, snip in zip(hit["lines"], hit["code_snippet"]):
                        if (hit["file"], ln) not in existing:
                            new_lines.append(ln)
                            new_snippets.append(snip)
                    if new_lines:
                        r["context"]["used_in"].append({
                            "file":         hit["file"],
                            "lines":        new_lines,
                            "code_snippet": new_snippets,
                        })

        results.append(r)

    log.info(
        "Analyzed %d secrets (%d with variable context, %d line-only passthrough)",
        len(results),
        len(results) - passthrough,
        passthrough,
    )
    return results


def save_output(data: list, path: str):
    try:
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(path, "w") as fh:
            fh.write(_json_dumps(data, 2))
    except OSError as e:
        log.error("Cannot write output: %s", e); sys.exit(1)


# ── Entry point ───────────────────────────────────────────────────────────────

def _parse_cli(argv=None):
    """Parse CLI; supports legacy report_dir layout and explicit -i/-o paths."""
    raw = list(argv if argv is not None else sys.argv[1:])
    force = "--force" in raw
    raw = [a for a in raw if a != "--force"]

    # Legacy: code_graph.py <repo> <report_dir> <workers>
    workers = None
    if (
        len(raw) >= 3
        and not raw[2].startswith("-")
        and raw[2].isdigit()
    ):
        workers = int(raw[2])
        raw = raw[:2] + raw[3:]

    parser = argparse.ArgumentParser(
        description="Build a code graph and enrich normalized secrets with context.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 code_graph.py <repo_path> <report_dir>
  python3 code_graph.py <repo_path> <report_dir> 8 --force
  python3 code_graph.py <repo_path> -i secrets.json -o analysis.json
  python3 code_graph.py <repo_path> <report_dir> -o /tmp/out.json
        """.strip(),
    )
    parser.add_argument(
        "repo_path",
        help="Repository root to index",
    )
    parser.add_argument(
        "report_dir",
        nargs="?",
        default=None,
        help="Directory with normalized-secrets.json and final-analysis.json (legacy)",
    )
    parser.add_argument(
        "-i", "--secrets",
        dest="secrets_path",
        metavar="PATH",
        help="Input secrets JSON (default: <report_dir>/normalized-secrets.json)",
    )
    parser.add_argument(
        "-o", "--output",
        dest="output_path",
        metavar="PATH",
        help="Output analysis JSON (default: <report_dir>/final-analysis.json)",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=None,
        help="Parallel worker processes (overrides legacy positional worker count)",
    )
    ns = parser.parse_args(raw)

    if ns.workers is not None:
        workers = ns.workers

    if ns.secrets_path:
        secrets_path = ns.secrets_path
    elif ns.report_dir:
        secrets_path = os.path.join(ns.report_dir, "normalized-secrets.json")
    else:
        parser.error("Provide <report_dir> or --secrets/-i")

    if ns.output_path:
        output_path = ns.output_path
    elif ns.report_dir:
        output_path = os.path.join(ns.report_dir, "final-analysis.json")
    else:
        parser.error("Provide <report_dir> or --output/-o")

    return ns.repo_path, secrets_path, output_path, workers, force


if __name__ == "__main__":
    repo_path, secrets_path, output_path, workers, force = _parse_cli()

    if not os.path.exists(secrets_path):
        log.error("Missing: %s", secrets_path)
        sys.exit(1)

    results = analyze(repo_path, secrets_path, workers=workers, force=force)
    save_output(results, output_path)
    log.info("Done → %s", output_path)
