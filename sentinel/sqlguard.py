"""Decide whether a SQL string can change data or leave a read-only transaction.

This is a lexer plus word lists, not a SQL parser, so it stays a tripwire: also use a read-only database account.
Databases disagree on where a string or comment ends, and an attacker can use that to hide a statement from a checker.
The text is therefore read the way PostgreSQL, MySQL and SQLite/SQL Server would each read it, and any hit counts.
"""

from __future__ import annotations

import re

_DIALECTS = ("postgres", "mysql", "ansi")
_DOLLAR = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_EXPLAIN = re.compile(r"^EXPLAIN\b\s*(?:\([^)]*\)|(?:(?:ANALYZE|VERBOSE|EXTENDED|QUERY\s+PLAN)\b\s*)*)\s*", re.IGNORECASE)
_FIRST_WORD = re.compile(r"[A-Za-z_]+")

_OBJECTS = (r"(?:TABLE|VIEW|INDEX|SCHEMA|DATABASE|SEQUENCE|FUNCTION|PROCEDURE|TRIGGER|ROLE|USER|TYPE|DOMAIN|EXTENSION|POLICY|RULE"
            r"|SERVER|COLUMN|AGGREGATE|CAST|OWNED|TABLESPACE|PUBLICATION|SUBSCRIPTION|EVENT)")
# A write that is recognisable wherever it stands in a statement (inside a CTE, or after another statement in T-SQL).
_WRITE = re.compile(
    r"(?<![\"\w.])(?:DELETE\s+FROM|INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|MERGE\s+INTO|TRUNCATE\s+(?:TABLE\b|[\w\".]+\s*(?:$|,|CASCADE\b|RESTRICT\b|RESTART\b))"
    r"|UPDATE\s+(?:OR\s+\w+\s+|ONLY\s+)?\S+(?:\s+(?:AS\s+)?(?!SET\b)\S+)?\s+SET"
    rf"|(?:DROP|ALTER|CREATE)\s+(?:(?:OR\s+REPLACE|UNIQUE|TEMP|TEMPORARY|UNLOGGED|MATERIALIZED|VIRTUAL|FOREIGN|CONCURRENTLY)\s+)*{_OBJECTS}"
    r"|(?:GRANT|REVOKE)\s+[\w\s,]+\s+(?:ON|TO|FROM)|EXEC(?:UTE)?\s*\()(?!\w)",
    re.IGNORECASE,
)
_SELECT_INTO = re.compile(r"(?<![\"\w.])SELECT\b.*?(?<![\"\w.])INTO\b(?!\")", re.IGNORECASE | re.DOTALL)
_SQL_START = frozenset({"SELECT", "WITH", "VALUES", "TABLE", "DECLARE", "IF"})

# SQL Server runs a second statement with no semicolon and no FROM/INTO: `SELECT 1 DELETE t`. Only used in strict mode,
# on statements that start as a read, because the same words occur in ordinary search phrases.
# The name is only looked ahead at, so that a rejected match does not hide the next word: `AS delete DELETE t`.
_BARE = re.compile(r"\b(DELETE|INSERT|MERGE|EXECUTE|EXEC|KILL)(?=\s+(?:TOP\s*\([^)]*\)\s*)?([\w\".#@]+))", re.IGNORECASE)
_INSERTED = re.compile(r"\s*(?:\([^)]*\)\s*)?(?:VALUES|SELECT|DEFAULT|EXEC)\b", re.IGNORECASE)
_MERGED = re.compile(r"\s*(?:AS\s+)?(?:\w+\s+)?USING\b", re.IGNORECASE)
# Before the word, these make it a name or part of a clause (`ON DELETE`, `AS delete`); after it, likewise (`delete FROM`).
_NAME_BEFORE = frozenset("SELECT ON FOR AS BY AFTER BEFORE OF OR AND WHEN THEN ELSE WHERE DISTINCT".split())
_NAME_AFTER = frozenset("FROM INTO AS AND OR IS IN NOT LIKE BETWEEN WHEN THEN ELSE END WHERE ORDER GROUP UNION LIMIT DESC ASC NULLS OVER"
                        " COLLATE ON JOIN".split())
_LAST_WORD = re.compile(r"\w*$")
# Right after these, a write keyword is a column or alias name: `SELECT delete FROM t` reads a column called delete.
_COLUMN_BEFORE = frozenset({"SELECT", "DISTINCT", "ALL", "AS"})


def _write_after_start(statement: str) -> re.Match[str] | None:
    for m in _WRITE.finditer(statement):
        before = statement[: m.start()].rstrip()
        if before.endswith(",") or _LAST_WORD.search(before).group(0).upper() in _COLUMN_BEFORE:  # type: ignore[union-attr]
            continue
        return m
    return None

# Strict mode: the caller asked for read-only SQL, so these may not even start a statement. The transaction commands are
# here because `COMMIT; ...` ends the read-only transaction that a server wraps around a query.
_STRICT_VERBS = frozenset(
    """ABORT ALTER ANALYZE ATTACH BEGIN CALL CHECKPOINT CLUSTER COMMENT COMMIT COPY CREATE DEALLOCATE DELETE DETACH DISCARD DO
    DROP END EXEC EXECUTE FLUSH GRANT IMPORT KILL OPTIMIZE REPAIR SHUTDOWN INSERT LISTEN LOAD LOCK MERGE NOTIFY PREPARE REASSIGN REFRESH REINDEX RELEASE RENAME
    REPLACE RESET REVOKE ROLLBACK SAVEPOINT SECURITY SET START TRUNCATE UNLISTEN UPDATE UPSERT VACUUM""".split()
)
# A read that takes row locks blocks writers, so it is not read-only: SELECT ... FOR UPDATE / FOR SHARE, or MySQL's LOCK IN SHARE MODE.
_LOCKING = re.compile(r"\bFOR\s+(?:NO\s+KEY\s+UPDATE|KEY\s+SHARE|UPDATE|SHARE)\b|\bLOCK\s+IN\s+SHARE\s+MODE\b", re.IGNORECASE)
# Functions that write, run other SQL, signal the server or read its files from inside a SELECT.
_FUNCTIONS = re.compile(
    r"(?<!\w)\"?(setval|nextval|set_config|lo_\w+|dblink\w*|query_to_xml\w*|table_to_xml\w*|pg_terminate_backend|pg_cancel_backend"
    r"|pg_reload_conf|pg_rotate_logfile|pg_switch_wal|pg_promote|pg_notify|pg_logical_emit_message|pg_create_\w+|pg_drop_\w+"
    r"|pg_stat_reset\w*|pg_sleep\w*|pg_(?:try_)?advisory_\w*lock\w*|sleep|benchmark|waitfor_delay|u&\"\w+|pg_file_\w+|pg_read_file|pg_read_binary_file|pg_ls_\w*dir|load_file|load_extension|readfile|writefile|xp_\w+|sp_executesql)\"?\s*\(",
    re.IGNORECASE,
)

# Custom functions whose names say they write, e.g. my_delete_all(). Only used in strict mode, and only a name
# heuristic: a function called tidy() that deletes rows still passes, so the database account must be read-only.
_WRITE_NAMED = re.compile(
    r"(?<!\w)\"?((?:\w+_)?(?:delete|drop|truncate|insert|update|remove|purge|destroy|wipe|grant|revoke|create)(?:_\w+)?)\"?\s*\(",
    re.IGNORECASE,
)
# The same in camelCase, e.g. deleteUser(). Case matters here, so that `updated(x)` or `removedat(x)` do not count.
_WRITE_CAMEL = re.compile(r"(?<!\w)\"?((?:delete|drop|truncate|insert|update|remove|purge|destroy|wipe)[A-Z]\w*)\"?\s*\(")
# Names that ask about a write instead of doing one, such as PostgreSQL's has_table_privilege() family.
_ASKS_ABOUT = ("has_", "is_", "can_", "last_")


def _write_named(statement: str) -> re.Match[str] | None:
    for pattern in (_WRITE_NAMED, _WRITE_CAMEL):
        for m in pattern.finditer(statement):
            name = m.group(1).lower()
            # `truncate(x, 2)` is a number function (MySQL, and others); TRUNCATE as a command starts the statement
            # and is caught as a verb. A bare `truncate` in the middle of a statement is therefore a function.
            if name.startswith(_ASKS_ABOUT) or name == "truncate":
                continue
            return m
    return None


def _bare_write(statement: str) -> str | None:
    for m in _BARE.finditer(statement):
        verb, name = m.group(1).upper(), m.group(2)
        before = statement[: m.start()].rstrip()
        if statement[: m.start()].endswith(('"', ".")) or before.endswith(tuple(",=<>+-*/(")):
            continue
        if _LAST_WORD.search(before).group(0).upper() in _NAME_BEFORE or name.upper() in _NAME_AFTER:  # type: ignore[union-attr]
            continue
        rest = statement[m.end(2) :]
        if (verb == "INSERT" and not _INSERTED.match(rest)) or (verb == "MERGE" and not _MERGED.match(rest)):
            continue
        if verb == "KILL" and not name.isdigit():
            continue
        return verb
    return None


# What in a dollar-quoted string could make another dialect read a different statement: a ";" or a quote or comment start.
_DOLLAR_RISK = re.compile(r"[;'\"`\\#]|--|/\*")


def _plain_dollar_literal(sql: str, opening: re.Match[str]) -> bool:
    """A PostgreSQL dollar-quoted string with nothing inside that another database could read as a second statement, a
    string end or a comment. MySQL and SQLite do not know dollar quotes, but `SELECT $$ drop table x $$` is a syntax
    error there (two names in a row), not a drop."""
    end = sql.find(opening.group(0), opening.end())
    return end >= 0 and not _DOLLAR_RISK.search(sql, opening.end(), end)


def _code_only(sql: str, dialect: str) -> str:
    """The text without comments and with every string literal emptied, as `dialect` would read it. Reading stops at an
    unterminated string or comment, which is a syntax error in the database."""
    out: list[str] = []
    i, n = 0, len(sql)
    in_mysql_hint = False

    def quoted(start: int, end_char: str, backslash: bool) -> int:
        j = start
        while j < n:
            if backslash and sql[j] == "\\":
                j += 2
            elif sql[j] == end_char:
                if sql[j + 1 : j + 2] != end_char:
                    return j + 1
                j += 2
            else:
                j += 1
        return -1

    while i < n:
        c, two = sql[i], sql[i : i + 2]
        if two == "--" and (dialect != "mysql" or sql[i + 2 : i + 3] in ("", " ", "\t", "\r", "\n")) or (c == "#" and dialect == "mysql"):
            ends = [p for p in (sql.find("\n", i), sql.find("\r", i)) if p >= 0]
            if not ends:
                break
            i = min(ends)
        elif dialect == "mysql" and sql[i : i + 3] == "/*!":  # MySQL runs the contents of these comments
            in_mysql_hint = True
            i = re.compile(r"/\*!\d*").match(sql, i).end()  # type: ignore[union-attr]
            out.append(" ")
        elif in_mysql_hint and two == "*/":
            in_mysql_hint = False
            out.append(" ")
            i += 2
        elif two == "/*":
            depth, i = 1, i + 2
            while depth and i < n:
                if sql[i : i + 2] == "*/":
                    depth, i = depth - 1, i + 2
                elif dialect == "postgres" and sql[i : i + 2] == "/*":
                    depth, i = depth + 1, i + 2
                else:
                    i += 1
            out.append(" ")
        elif c == "'" or (c == '"' and dialect == "mysql"):
            escapes = dialect == "mysql" or (dialect == "postgres" and sql[i - 1 : i] in ("e", "E") and not re.match(r"\w", sql[i - 2 : i - 1] or " "))
            i = quoted(i + 1, c, escapes)
            if i < 0:
                break
            out.append("''")
        elif c == '"' or (c == "`" and dialect != "postgres") or (c == "[" and dialect == "ansi"):
            end = quoted(i + 1, "]" if c == "[" else c, False)
            if end < 0:
                break
            # Spaces and signs become "_", so that a quoted function such as "delete user"() keeps a name that says so.
            out.append('"' + re.sub(r"\W", "_", sql[i + 1 : end - 1]) + '"')
            i = end
        elif c == "$" and not re.match(r"\w", sql[i - 1 : i] or " ") and (m := _DOLLAR.match(sql, i)) and (
                dialect == "postgres" or _plain_dollar_literal(sql, m)):
            end = sql.find(m.group(0), m.end())
            if end < 0:
                break
            out.append("''")
            i = end + len(m.group(0))
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _check(code: str, strict: bool) -> str | None:
    for statement in code.split(";"):
        statement = _EXPLAIN.sub("", statement.strip().lstrip("({ \t\r\n"))
        word = _FIRST_WORD.match(statement)
        if not word:
            continue
        verb = word.group(0).upper()
        if strict:
            if verb in _STRICT_VERBS:
                return verb
            if verb == "PRAGMA" and "=" in statement:
                return "PRAGMA ="
            if (m := _FUNCTIONS.search(statement) or _write_named(statement)):
                return f"{m.group(1).upper()}()"
            if _LOCKING.search(statement):
                return "FOR UPDATE"
        if strict and verb in _SQL_START and (bare := _bare_write(statement)):
            return bare
        m = _WRITE.match(statement) or (_write_after_start(statement) or _SELECT_INTO.search(statement) if verb in _SQL_START else None)
        if m:
            return "SELECT INTO" if m.re is _SELECT_INTO else " ".join(m.group(0).upper().split()[:2])
    return None


def mutating_keyword(sql: str, *, strict: bool) -> str | None:
    """The command that makes this SQL more than a read, or None.

    `strict` is for text that is known to be SQL (read-only mode is on). Without it the text may be an ordinary search
    phrase in a field called `query`, so only unmistakable statements count."""
    for dialect in _DIALECTS:
        hit = _check(_code_only(sql, dialect), strict)
        if hit:
            return hit
    return None
