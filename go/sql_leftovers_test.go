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
