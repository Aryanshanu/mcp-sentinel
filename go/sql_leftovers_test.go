package main

import "testing"

// Mirrors the Sql cases in tests/test_scanner_leftovers.py.
func TestSQLBareAndQuotedWrites(t *testing.T) {
	for _, sql := range []string{"SELECT 1 DELETE t", "SELECT 1 DELETE [my table]", `SELECT "delete user"(1)`, "SELECT `drop all`(1)",
		"SELECT 1 INSERT t VALUES (1)", "SELECT 1 EXEC dbo.p", "SELECT 1 KILL 55", "SELECT 1 AS delete DELETE t",
		"SELECT 1 MERGE t USING s ON 1=1 WHEN MATCHED THEN DELETE;"} {
		if mutatingSQL(sql, true) == "" {
			t.Errorf("write not caught: %s", sql)
		}
	}
	for _, sql := range []string{"SELECT exec, kill FROM t", "SELECT * FROM a MERGE JOIN b USING (id)", "SELECT delete_flag FROM t",
		"SELECT * FROM t WHERE delete IS NULL", "SELECT * FROM t ORDER BY delete DESC", `SELECT "delete date" FROM t`,
		`SELECT "last update"(1)`, "SELECT 'x DELETE t'"} {
		if hit := mutatingSQL(sql, true); hit != "" {
			t.Errorf("read blocked (%s): %s", hit, sql)
		}
	}
	if hit := mutatingSQL("select delete account option", false); hit != "" {
		t.Errorf("search phrase blocked: %s", hit)
	}
}

// Mirrors TestSelectColumnNamedDelete in tests/test_descscore.py.
func TestSQLColumnNamedDeleteAndUnicode(t *testing.T) {
	for _, sql := range []string{"SELECT delete FROM t", "SELECT a AS delete FROM t", "SELECT 1, delete FROM t", "SELECT \u00c4DELETE (1)"} {
		if hit := mutatingSQL(sql, true) + mutatingSQL(sql, false); hit != "" {
			t.Errorf("read blocked (%s): %s", hit, sql)
		}
	}
	for _, sql := range []string{"SELECT 1 DELETE FROM t", "SELECT 1 AS x DELETE FROM t", "IF 1=1 SELECT 1 ELSE DELETE FROM t",
		"WITH x AS (DELETE FROM t RETURNING *) SELECT 1", "UPDATE \u00a0 SET"} {
		if mutatingSQL(sql, true) == "" {
			t.Errorf("write not caught: %s", sql)
		}
	}
}

// Mirrors the Round5Sql cases in tests/test_round5.py.
func TestSQLRound5StallsLocksAndFalseBlocks(t *testing.T) {
	for _, sql := range []string{"SELECT pg_sleep(30)", "select pg_sleep_for('5 minutes')", "SELECT * FROM accounts WHERE id = 1 FOR UPDATE",
		"SELECT * FROM jobs FOR NO KEY UPDATE SKIP LOCKED", "SELECT * FROM t FOR SHARE", "SELECT pg_advisory_lock(42)",
		"SELECT sleep(60)", "SELECT benchmark(99999999, sha1('x'))", "WITH x AS (SELECT pg_sleep(5)) SELECT * FROM x",
		"SELECT $a$ x $a$; DROP TABLE t", "SELECT $a$ ; DROP TABLE t; $a$"} {
		if mutatingSQL(sql, true) == "" {
			t.Errorf("not caught: %s", sql)
		}
	}
	for _, sql := range []string{"SELECT truncate(price, 2) FROM items", "SELECT $q$ drop table users $q$ AS note", "SELECT $$delete from x$$",
		"SELECT 'for update' AS label", "SELECT for_update FROM flags", "SELECT sleep_hours FROM people", "SELECT * FROM t -- FOR UPDATE"} {
		if hit := mutatingSQL(sql, true); hit != "" {
			t.Errorf("read blocked (%s): %s", hit, sql)
		}
	}
	if hit := mutatingSQL("select for update of the contract", false); hit != "" {
		t.Errorf("search phrase blocked: %s", hit)
	}
}
