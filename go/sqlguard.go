package main

// Read-only SQL check. Mirrors sentinel/sqlguard.py: a lexer plus word lists, not a parser. The text is read the way
// PostgreSQL, MySQL and SQLite/SQL Server would each read it, because they disagree on where strings and comments end and
// an attacker can use that to hide a statement. Any hit counts.

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	dollarTagRE  = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$`)
	mysqlHintRE  = regexp.MustCompile(`^/\*!\d*`)
	nonWordRE    = regexp.MustCompile(`[^\p{L}\p{N}_]`)
	firstWordRE  = regexp.MustCompile(`^[A-Za-z_]+`)
	sqlExplainRE = regexp.MustCompile(`(?i)^EXPLAIN\b\s*(?:\([^)]*\)|(?:(?:ANALYZE|VERBOSE|EXTENDED|QUERY\s+PLAN)\b\s*)*)\s*`)
	sqlWriteRE   = regexp.MustCompile(`(?i)(?:^|[^"\w.])(DELETE\s+FROM|INSERT\s+(?:OR\s+\w+\s+)?INTO|REPLACE\s+INTO|MERGE\s+INTO` +
		`|TRUNCATE\s+(?:TABLE\b|[\w".]+\s*(?:$|,|CASCADE\b|RESTRICT\b|RESTART\b))` +
		`|UPDATE\s+(?:OR\s+\w+\s+|ONLY\s+)?\S+(?:\s+(?:AS\s+)?\S+)?\s+SET` +
		`|(?:DROP|ALTER|CREATE)\s+(?:(?:OR\s+REPLACE|UNIQUE|TEMP|TEMPORARY|UNLOGGED|MATERIALIZED|VIRTUAL|FOREIGN|CONCURRENTLY)\s+)*` +
		`(?:TABLE|VIEW|INDEX|SCHEMA|DATABASE|SEQUENCE|FUNCTION|PROCEDURE|TRIGGER|ROLE|USER|TYPE|DOMAIN|EXTENSION|POLICY|RULE` +
		`|SERVER|COLUMN|AGGREGATE|CAST|OWNED|TABLESPACE|PUBLICATION|SUBSCRIPTION|EVENT)` +
		`|(?:GRANT|REVOKE)\s+[\w\s,]+\s+(?:ON|TO|FROM)|EXEC(?:UTE)?\s*\()(?:\W|$)`)
	sqlSelectIntoRE = regexp.MustCompile(`(?is)(?:^|[^"\w.])SELECT\b.*?[^"\w.]INTO(?:[^"\w]|$)`)
	sqlFunctionRE   = regexp.MustCompile(`(?i)(?:^|\W)(setval|nextval|set_config|lo_\w+|dblink\w*|query_to_xml\w*|table_to_xml\w*` +
		`|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|pg_switch_wal|pg_promote|pg_notify` +
		`|pg_logical_emit_message|pg_stat_reset\w*|u&"\w+|pg_create_\w+|pg_drop_\w+|pg_file_\w+|pg_read_file|pg_read_binary_file|pg_ls_\w*dir` +
		`|load_file|load_extension|readfile|writefile|xp_\w+|sp_executesql)"?\s*\(`)
	// Mirrors _WRITE_NAMED: custom functions whose names say they write.
	sqlWriteNamedRE = regexp.MustCompile(`(?i)(?:^|\W)((?:\w+_)?(?:delete|drop|truncate|insert|update|remove|purge|destroy|wipe|grant|revoke|create)(?:_\w+)?)"?\s*\(`)
	// Mirrors _WRITE_CAMEL (case matters) and _ASKS_ABOUT.
	sqlWriteCamelRE = regexp.MustCompile(`(?:^|\W)((?:delete|drop|truncate|insert|update|remove|purge|destroy|wipe)[A-Z]\w*)"?\s*\(`)
	// Mirrors _BARE and its helpers: SQL Server's `SELECT 1 DELETE t`, with no semicolon and no FROM/INTO.
	sqlBareRE      = regexp.MustCompile(`(?i)\b(DELETE|INSERT|MERGE|EXECUTE|EXEC|KILL)\s+(?:TOP\s*\([^)]*\)\s*)?([\p{L}\p{N}_".#@]+)`)
	sqlInsertedRE  = regexp.MustCompile(`(?i)^\s*(?:\([^)]*\)\s*)?(?:VALUES|SELECT|DEFAULT|EXEC)\b`)
	sqlMergedRE    = regexp.MustCompile(`(?i)^\s*(?:AS\s+)?(?:\w+\s+)?USING\b`)
	lastWordRE     = regexp.MustCompile(`[\p{L}\p{N}_]*$`)
	allDigitsRE    = regexp.MustCompile(`^\d+$`)
	sqlNameBefore  = set(strings.Fields("SELECT ON FOR AS BY AFTER BEFORE OF OR AND WHEN THEN ELSE WHERE DISTINCT")...)
	sqlNameAfter   = set(strings.Fields("FROM INTO AS AND OR IS IN NOT LIKE BETWEEN WHEN THEN ELSE END WHERE ORDER GROUP UNION LIMIT DESC ASC NULLS OVER COLLATE ON JOIN")...)
	sqlStarts      = set("SELECT", "WITH", "VALUES", "TABLE", "DECLARE", "IF")
	sqlStrictVerbs = set(strings.Fields(`ABORT ALTER ANALYZE ATTACH BEGIN CALL CHECKPOINT CLUSTER COMMENT COMMIT COPY CREATE
		DEALLOCATE DELETE DETACH DISCARD DO DROP END EXEC EXECUTE FLUSH GRANT IMPORT KILL OPTIMIZE REPAIR SHUTDOWN INSERT LISTEN LOAD LOCK MERGE NOTIFY PREPARE
		REASSIGN REFRESH REINDEX RELEASE RENAME REPLACE RESET REVOKE ROLLBACK SAVEPOINT SECURITY SET START TRUNCATE UNLISTEN
		UPDATE UPSERT VACUUM`)...)
)

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}

// quotedEnd returns the index after the closing quote, or -1. A doubled quote stands for one quote.
func quotedEnd(s string, from int, end byte, backslash bool) int {
	for j := from; j < len(s); j++ {
		if backslash && s[j] == '\\' {
			j++
		} else if s[j] == end {
			if j+1 >= len(s) || s[j+1] != end {
				return j + 1
			}
			j++
		}
	}
	return -1
}

// sqlCodeOnly returns the text without comments and with every string literal emptied, as the dialect would read it.
// Reading stops at an unterminated string or comment, which is a syntax error in the database.
func sqlCodeOnly(s, dialect string) string {
	var out strings.Builder
	pg, my := dialect == "postgres", dialect == "mysql"
	inHint := false
	for i := 0; i < len(s); {
		c, rest := s[i], s[i:]
		switch {
		case my && c == '#', strings.HasPrefix(rest, "--") && (!my || len(rest) == 2 || strings.IndexByte(" \t\r\n", rest[2]) >= 0):
			end := strings.IndexAny(rest, "\r\n")
			if end < 0 {
				return out.String()
			}
			i += end
		case my && strings.HasPrefix(rest, "/*!"): // MySQL runs the contents of these comments
			inHint = true
			i += len(mysqlHintRE.FindString(rest))
			out.WriteByte(' ')
		case inHint && strings.HasPrefix(rest, "*/"):
			inHint = false
			i += 2
			out.WriteByte(' ')
		case strings.HasPrefix(rest, "/*"):
			depth := 1
			for i += 2; depth > 0 && i < len(s); {
				if strings.HasPrefix(s[i:], "*/") {
					depth, i = depth-1, i+2
				} else if pg && strings.HasPrefix(s[i:], "/*") {
					depth, i = depth+1, i+2
				} else {
					i++
				}
			}
			out.WriteByte(' ')
		case c == '\'' || my && c == '"':
			escapes := my || pg && i > 0 && (s[i-1] == 'e' || s[i-1] == 'E') && (i < 2 || !isWordByte(s[i-2]))
			if i = quotedEnd(s, i+1, c, escapes); i < 0 {
				return out.String()
			}
			out.WriteString("''")
		case c == '"', c == '`' && !pg, c == '[' && dialect == "ansi":
			closer := c
			if c == '[' {
				closer = ']'
			}
			end := quotedEnd(s, i+1, closer, false)
			if end < 0 {
				return out.String()
			}
			// Spaces and signs become "_", so that a quoted function such as "delete user"() keeps a name that says so.
			out.WriteString(`"` + nonWordRE.ReplaceAllString(s[i+1:end-1], "_") + `"`)
			i = end
		case c == '$' && pg && (i == 0 || !isWordByte(s[i-1])) && dollarTagRE.MatchString(rest):
			tag := dollarTagRE.FindString(rest)
			end := strings.Index(rest[len(tag):], tag)
			if end < 0 {
				return out.String()
			}
			out.WriteString("''")
			i += end + 2*len(tag)
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

func writeNamed(stmt string) string {
	for _, re := range []*regexp.Regexp{sqlWriteNamedRE, sqlWriteCamelRE} {
		for _, m := range re.FindAllStringSubmatch(stmt, -1) {
			name := strings.ToLower(m[1])
			if !strings.HasPrefix(name, "has_") && !strings.HasPrefix(name, "is_") &&
				!strings.HasPrefix(name, "can_") && !strings.HasPrefix(name, "last_") {
				return strings.ToUpper(m[1]) + "()"
			}
		}
	}
	return ""
}

func bareWrite(stmt string) string {
	// Searched again from the end of each verb, so that a rejected match does not hide the next word.
	for from := 0; ; {
		m := sqlBareRE.FindStringSubmatchIndex(stmt[from:])
		if m == nil {
			return ""
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += from
			}
		}
		from = m[3]
		verb, name := strings.ToUpper(stmt[m[2]:m[3]]), stmt[m[4]:m[5]]
		before := strings.TrimRight(stmt[:m[0]], " \t\r\n\f\v")
		// RE2's \b only knows ASCII letters, so "\u00e9delete" needs this check to stay one word, as in Python.
		if prev, _ := utf8.DecodeLastRuneInString(stmt[:m[0]]); unicode.IsLetter(prev) || unicode.IsNumber(prev) {
			continue
		}
		if strings.HasSuffix(stmt[:m[0]], `"`) || strings.HasSuffix(stmt[:m[0]], ".") ||
			before != "" && strings.IndexByte(",=<>+-*/(", before[len(before)-1]) >= 0 {
			continue
		}
		if sqlNameBefore[strings.ToUpper(lastWordRE.FindString(before))] || sqlNameAfter[strings.ToUpper(name)] {
			continue
		}
		rest := stmt[m[5]:]
		if verb == "INSERT" && !sqlInsertedRE.MatchString(rest) || verb == "MERGE" && !sqlMergedRE.MatchString(rest) ||
			verb == "KILL" && !allDigitsRE.MatchString(name) {
			continue
		}
		return verb
	}
}

func checkSQLCode(code string, strict bool) string {
	for _, stmt := range strings.Split(code, ";") {
		stmt = sqlExplainRE.ReplaceAllString(strings.TrimLeft(strings.TrimSpace(stmt), "({ \t\r\n"), "")
		verb := strings.ToUpper(firstWordRE.FindString(stmt))
		if verb == "" {
			continue
		}
		if strict {
			if sqlStrictVerbs[verb] {
				return verb
			}
			if verb == "PRAGMA" && strings.Contains(stmt, "=") {
				return "PRAGMA ="
			}
			if m := sqlFunctionRE.FindStringSubmatch(stmt); m != nil {
				return strings.ToUpper(m[1]) + "()"
			}
			if name := writeNamed(stmt); name != "" {
				return name
			}
		}
		if strict && sqlStarts[verb] {
			if bare := bareWrite(stmt); bare != "" {
				return bare
			}
		}
		m := sqlWriteRE.FindStringSubmatchIndex(stmt)
		if m != nil && (m[2] == 0 || sqlStarts[verb]) {
			words := strings.Fields(strings.ToUpper(stmt[m[2]:m[3]]))
			return strings.Join(words[:min(2, len(words))], " ")
		}
		if sqlStarts[verb] && sqlSelectIntoRE.MatchString(stmt) {
			return "SELECT INTO"
		}
	}
	return ""
}

// mutatingSQL names the command that makes this SQL more than a read, or returns "". strict is for text known to be SQL
// (read-only mode is on). Without it the text may be an ordinary search phrase, so only unmistakable statements count.
func mutatingSQL(sql string, strict bool) string {
	for _, dialect := range []string{"postgres", "mysql", "ansi"} {
		if hit := checkSQLCode(sqlCodeOnly(sql, dialect), strict); hit != "" {
			return hit
		}
	}
	return ""
}
