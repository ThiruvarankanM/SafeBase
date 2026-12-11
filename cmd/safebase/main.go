package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ThiruvarankanM/SafeBase/internal/parser"
)

var version = "dev"

const usage = `SafeBase — catch dangerous SQL before it runs.

Usage:
  safebase check [--agent] "SQL" ["SQL" ...]   rate each query
  safebase check [--agent] < migration.sql     rate a whole file
  safebase version

check exits with status 1 if anything is CRITICAL, so it works as a CI gate.
To guard a live database, run safebase-proxy (see the README).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "check":
		os.Exit(check(os.Args[2:], os.Stdin, os.Stdout))
	case "version", "--version":
		fmt.Println("safebase", version)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func check(args []string, stdin io.Reader, out io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	agent := fs.Bool("agent", false, "rate the queries as if an AI agent sent them")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	queries := fs.Args()
	if len(queries) == 0 {
		data, err := io.ReadAll(stdin)
		if err != nil {
			fmt.Fprintln(out, "read stdin:", err)
			return 2
		}
		queries = []string{string(data)}
	}

	c := parser.NewClassifier()
	code := 0
	for _, q := range queries {
		r := c.Classify(q, *agent)
		fmt.Fprintf(out, "%s%-8s%s  %s\n", color(r.Risk), r.Risk, reset(), oneLine(q))
		fmt.Fprintf(out, "          %s\n", r.Reason)
		if r.Risk == parser.RiskCritical {
			code = 1
		}
	}
	return code
}

func oneLine(q string) string {
	q = strings.Join(strings.Fields(q), " ")
	if len(q) > 70 {
		q = q[:67] + "..."
	}
	return q
}

func color(r parser.RiskLevel) string {
	if !useColor() {
		return ""
	}
	switch r {
	case parser.RiskCritical:
		return "\033[1;31m"
	case parser.RiskMedium:
		return "\033[1;33m"
	default:
		return "\033[1;32m"
	}
}

func reset() string {
	if !useColor() {
		return ""
	}
	return "\033[0m"
}

func useColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
