"""Minimal, dependency-free Terraform (HCL) lexer.

Finds top-level blocks and comment spans while correctly skipping
strings (with ${...} / %{...} interpolation), heredocs and comments.
Good enough for block extraction, renaming and comment stripping; it is
not a full HCL parser.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

HEREDOC_RE = re.compile(r"<<(-?)\s*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")
HEADER_RE = re.compile(r'([A-Za-z_][\w-]*)((?:\s+(?:"[^"\n]*"|[A-Za-z_][\w-]*))*)\s*$')


@dataclass
class Block:
    kind: str                 # resource, data, module, variable, ...
    labels: list[str]         # e.g. ["aws_s3_bucket", "data"]
    start: int                # char offset of header start
    end: int                  # char offset just after closing brace
    text: str = field(repr=False, default="")

    @property
    def address(self) -> str | None:
        if self.kind == "resource" and len(self.labels) >= 2:
            return f"{self.labels[0]}.{self.labels[1]}"
        if self.kind == "data" and len(self.labels) >= 2:
            return f"data.{self.labels[0]}.{self.labels[1]}"
        if self.kind == "module" and self.labels:
            return f"module.{self.labels[0]}"
        return None


class HCLError(ValueError):
    pass


def lex(text: str):
    """Return (brace_events, comment_spans).

    brace_events: list of (pos, '{' or '}') for braces in *code* context
    (including braces inside interpolations, which are balanced anyway).
    comment_spans: list of (start, end) for comments in code context.
    """
    events: list[tuple[int, str]] = []
    comments: list[tuple[int, int]] = []
    # stack entries: ["code", None] | ["str", None] | ["interp", depth]
    stack: list[list] = [["code", None]]
    i, n = 0, len(text)
    while i < n:
        mode = stack[-1][0]
        c = text[i]
        if mode in ("code", "interp"):
            if c == '"':
                stack.append(["str", None]); i += 1; continue
            if c == "#" or text.startswith("//", i):
                j = text.find("\n", i)
                j = n if j == -1 else j
                comments.append((i, j)); i = j; continue
            if text.startswith("/*", i):
                j = text.find("*/", i + 2)
                if j == -1:
                    raise HCLError("unterminated /* comment")
                comments.append((i, j + 2)); i = j + 2; continue
            if text.startswith("<<", i):
                m = HEREDOC_RE.match(text, i)
                if m:
                    marker = m.group(2)
                    j = m.end()
                    end_re = re.compile(r"^[ \t]*" + re.escape(marker) + r"[ \t]*$", re.M)
                    em = end_re.search(text, j)
                    if not em:
                        raise HCLError(f"unterminated heredoc {marker}")
                    i = em.end(); continue
            if c == "{":
                if mode == "interp":
                    stack[-1][1] += 1
                events.append((i, "{")); i += 1; continue
            if c == "}":
                if mode == "interp":
                    if stack[-1][1] == 0:
                        stack.pop(); i += 1; continue
                    stack[-1][1] -= 1
                events.append((i, "}")); i += 1; continue
            i += 1; continue
        # string mode
        if c == "\\":
            i += 2; continue
        if c == '"':
            stack.pop(); i += 1; continue
        if text.startswith("$${", i) or text.startswith("%%{", i):
            i += 3; continue  # escaped literal, not an interpolation
        if text.startswith("${", i) or text.startswith("%{", i):
            stack.append(["interp", 0]); i += 2; continue
        i += 1
    if len(stack) != 1:
        raise HCLError("unbalanced strings or interpolation")
    return events, comments


def top_level_blocks(text: str) -> list[Block]:
    events, _ = lex(text)
    blocks: list[Block] = []
    depth = 0
    open_pos = None
    for pos, ch in events:
        if ch == "{":
            if depth == 0:
                open_pos = pos
            depth += 1
        else:
            depth -= 1
            if depth < 0:
                raise HCLError(f"unbalanced '}}' at {pos}")
            if depth == 0 and open_pos is not None:
                line_start = text.rfind("\n", 0, open_pos) + 1
                header = text[line_start:open_pos]
                m = HEADER_RE.search(header)
                if m and "=" not in header:
                    kind = m.group(1)
                    labels = re.findall(r'"([^"\n]*)"|([A-Za-z_][\w-]*)', m.group(2))
                    labels = [a or b for a, b in labels]
                    blocks.append(Block(kind, labels, line_start, pos + 1, text[line_start:pos + 1]))
                open_pos = None
    if depth != 0:
        raise HCLError("unbalanced '{'")
    return blocks


def strip_comments(text: str) -> str:
    _, comments = lex(text)
    out, last = [], 0
    for s, e in comments:
        out.append(text[last:s]); last = e
    out.append(text[last:])
    stripped = "".join(out)
    # drop trailing whitespace left behind and collapse blank-line runs
    stripped = "\n".join(line.rstrip() for line in stripped.splitlines())
    return re.sub(r"\n{3,}", "\n\n", stripped).strip() + "\n"


def resource_blocks(text: str) -> list[Block]:
    return [b for b in top_level_blocks(text) if b.kind == "resource" and len(b.labels) >= 2]


def find_resource(text: str, address: str) -> Block | None:
    for b in resource_blocks(text):
        if b.address == address:
            return b
    return None


def is_balanced(text: str) -> bool:
    try:
        top_level_blocks(text)
        return True
    except HCLError:
        return False
