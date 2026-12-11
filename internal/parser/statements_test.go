package parser

import (
	"reflect"
	"testing"
)

func TestStatements(t *testing.T) {
	sql := "CREATE TABLE a (x text default ';');\n-- note; not a split\nDROP TABLE b; /* ; */\nDO $$ BEGIN PERFORM 1; END $$;\n"
	want := []string{
		"CREATE TABLE a (x text default ';')",
		"-- note; not a split\nDROP TABLE b",
		"/* ; */\nDO $$ BEGIN PERFORM 1; END $$",
	}
	if got := Statements(sql); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}
