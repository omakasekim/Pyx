package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/omakasekim/Pyx/pkg/gatekeeper"
	"github.com/omakasekim/Pyx/pkg/proxy"
)

const Version = "0.8.1"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pyx", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listenAddr := fs.String("listen", ":5433", "TCP address to listen for PostgreSQL client connections")
	targetAddr := fs.String("target", "localhost:5432", "Target PostgreSQL server address")
	mode := fs.String("mode", "strict", "Operational mode: 'strict' (reject hazardous queries) or 'audit' (log only)")
	inspectQuery := fs.String("inspect", "", "Standalone mode: inspect a SQL string for hazards without starting proxy")
	inspectFile := fs.String("inspect-file", "", "Standalone mode: inspect a SQL file (or '-' for stdin) for hazards")
	format := fs.String("format", "text", "Output format for standalone inspection: 'text' or 'json'")
	policyPath := fs.String("policy", "", "Path to JSON policy configuration file")
	maxLockTimeout := fs.String("max-lock-timeout", "", "Maximum permitted lock_timeout duration (e.g. '5s', '500ms')")
	auditLogPath := fs.String("audit-log", "", "File path (or '-' for stdout) for NDJSON audit trail logging")
	metricsAddr := fs.String("metrics-addr", "", "Optional HTTP listen address for /metrics JSON and /healthz (e.g. '127.0.0.1:9090')")
	reportJSONPath := fs.String("report-json", "", "Optional file path to write final JSON metrics report on shutdown")
	maxBackendMessage := fs.String("max-backend-message", "1GiB", "Largest backend-to-client message relayed (bytes, or with KiB/MiB/GiB suffix); larger ones are streamed, not buffered")
	copyProgram := fs.String("copy-program", "", "Policy for COPY ... FROM/TO PROGRAM: deny (default), warn or allow")
	copyServerFile := fs.String("copy-server-file", "", "Policy for COPY ... FROM/TO a server file: deny, warn (default) or allow")
	allowFunctionCall := fs.String("allow-function-call", "", "Comma-separated functions (name or schema.name) clients may call with the FunctionCall message, besides the large-object functions")
	verbose := fs.Bool("verbose", true, "Enable detailed wire interception logs")
	showVersion := fs.Bool("version", false, "Print Pyx version and exit")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "pyx: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "Pyx PostgreSQL Wire-Protocol Proxy & Query Gatekeeper v%s\n", Version)
		return 0
	}

	explicitFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	modeLower := strings.ToLower(strings.TrimSpace(*mode))
	if modeLower != "strict" && modeLower != "audit" {
		fmt.Fprintf(stderr, "pyx: invalid --mode %q (expected 'strict' or 'audit')\n", *mode)
		return 2
	}
	formatLower := strings.ToLower(strings.TrimSpace(*format))
	if formatLower != "text" && formatLower != "json" {
		fmt.Fprintf(stderr, "pyx: invalid --format %q (expected 'text' or 'json')\n", *format)
		return 2
	}

	pol := gatekeeper.DefaultPolicy(modeLower == "strict")
	if *policyPath != "" {
		loaded, err := gatekeeper.LoadPolicyFile(*policyPath)
		if err != nil {
			fmt.Fprintf(stderr, "pyx: failed to load policy: %v\n", err)
			return 2
		}
		pol = loaded
		if explicitFlags["mode"] {
			pol.StrictMode = (modeLower == "strict")
		}
	}
	if *maxLockTimeout != "" {
		pol.MaxLockTimeout = *maxLockTimeout
	}
	if *copyProgram != "" {
		pol.CopyProgram = gatekeeper.CopyAction(strings.ToLower(*copyProgram))
	}
	if *copyServerFile != "" {
		pol.CopyServerFile = gatekeeper.CopyAction(strings.ToLower(*copyServerFile))
	}
	for _, fn := range strings.Split(*allowFunctionCall, ",") {
		if fn = strings.TrimSpace(fn); fn != "" {
			pol.AllowFunctionCalls = append(pol.AllowFunctionCalls, fn)
		}
	}
	maxBackend, err := parseSize(*maxBackendMessage)
	if err != nil {
		fmt.Fprintf(stderr, "pyx: invalid --max-backend-message: %v\n", err)
		return 2
	}
	if err := pol.Validate(); err != nil {
		fmt.Fprintf(stderr, "pyx: invalid policy configuration: %v\n", err)
		return 2
	}

	// Standalone SQL inspection mode (inline or file/stdin)
	if explicitFlags["inspect"] || explicitFlags["inspect-file"] {
		sqlText := *inspectQuery
		source := "<inline>"
		if *inspectFile != "" || !explicitFlags["inspect"] {
			source = *inspectFile
			var raw []byte
			var err error
			if *inspectFile == "-" {
				source = "<stdin>"
				raw, err = io.ReadAll(stdin)
			} else {
				raw, err = os.ReadFile(*inspectFile)
			}
			if err != nil {
				fmt.Fprintf(stderr, "pyx: failed to read SQL input %s: %v\n", source, err)
				return 2
			}
			sqlText = string(raw)
		}

		gk := gatekeeper.NewWithPolicy(pol)
		report := gk.BuildReport(sqlText, source)

		if formatLower == "json" {
			data, err := gatekeeper.FormatReportJSON(report)
			if err != nil {
				fmt.Fprintf(stderr, "pyx: failed to encode JSON report: %v\n", err)
				return 2
			}
			fmt.Fprintln(stdout, string(data))
		} else {
			if report.Clean {
				fmt.Fprintln(stdout, "Pyx Gatekeeper: Clean. Zero database wire hazards identified.")
			} else {
				fmt.Fprintf(stdout, "Pyx Gatekeeper: %d hazard(s) identified across %d statement(s):\n\n",
					report.HazardCount, report.StatementCount)
				fmt.Fprint(stdout, gatekeeper.FormatHazards(report.Hazards))
			}
		}

		if report.Blocked {
			return 1
		}
		return 0
	}

	var auditWriter io.Writer
	var auditFile *os.File
	if *auditLogPath != "" {
		if *auditLogPath == "-" {
			auditWriter = stdout
		} else {
			f, err := os.OpenFile(*auditLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				fmt.Fprintf(stderr, "pyx: failed to open audit log %q: %v\n", *auditLogPath, err)
				return 2
			}
			auditFile = f
			auditWriter = f
			defer func() {
				if err := auditFile.Close(); err != nil {
					log.Printf("[pyx] failed to close audit log: %v", err)
				}
			}()
		}
	}

	cfg := proxy.Config{
		ListenAddr:  *listenAddr,
		TargetAddr:  *targetAddr,
		StrictMode:  pol.StrictMode,
		Policy:      &pol,
		Verbose:     *verbose,
		AuditWriter: auditWriter,
		MetricsAddr: *metricsAddr,

		MaxBackendMessage: maxBackend,
	}

	srv := proxy.NewServer(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			log.Println("[pyx] shutdown signal received, closing connections...")
			cancel()
			_ = srv.Close()
		case <-ctx.Done():
		}
	}()

	modeLabel := "STRICT (active wire rejection)"
	if !pol.StrictMode {
		modeLabel = "AUDIT (passive telemetry logging)"
	}

	log.Printf("[pyx] starting PostgreSQL 3.0 wire gatekeeper v%s on %s -> %s [mode: %s]",
		Version, *listenAddr, *targetAddr, modeLabel)
	if *metricsAddr != "" {
		log.Printf("[pyx] exposing telemetry HTTP endpoints on http://%s/metrics and /healthz", *metricsAddr)
	}

	if err := srv.Start(ctx); err != nil {
		log.Printf("[pyx] fatal server error: %v", err)
		return 1
	}

	m := srv.GetMetrics()
	log.Printf("[pyx] shutdown complete. Connections: %d, Queries: %d (simple: %d, extended: %d), Hazards: %d, Blocked: %d, Inspect p95: %.2fus",
		m.TotalConnections, m.TotalQueries, m.SimpleQueries, m.ExtendedQueries,
		m.HazardsDetected, m.BlockedQueries, m.InspectionLatency.P95US)

	if *reportJSONPath != "" {
		data, err := m.MarshalJSONReport()
		if err != nil {
			log.Printf("[pyx] failed to marshal shutdown JSON report: %v", err)
			return 1
		}
		if err := writeFileAtomic(*reportJSONPath, append(data, '\n')); err != nil {
			log.Printf("[pyx] failed to write shutdown JSON report to %q: %v", *reportJSONPath, err)
			return 1
		}
		log.Printf("[pyx] wrote shutdown telemetry JSON report to %s", *reportJSONPath)
	}

	return 0
}

// writeFileAtomic replaces path only once the new content is safely on disk, so
// a crash or a full disk leaves the previous file whole. Devices and pipes are
// written directly.
func writeFileAtomic(path string, data []byte) error {
	if fi, err := os.Stat(path); err == nil && !fi.Mode().IsRegular() {
		return os.WriteFile(path, data, 0o600)
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// parseSize parses a positive byte count such as "1048576", "64KiB", "256MB"
// or "1g" (K, M and G are binary multiples). The result must fit a PostgreSQL
// message length field.
func parseSize(s string) (int, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	mult := 1
	for _, suf := range []struct {
		s string
		m int
	}{{"kib", 1 << 10}, {"mib", 1 << 20}, {"gib", 1 << 30}, {"kb", 1 << 10}, {"mb", 1 << 20}, {"gb", 1 << 30}, {"k", 1 << 10}, {"m", 1 << 20}, {"g", 1 << 30}, {"b", 1}} {
		if strings.HasSuffix(t, suf.s) {
			t, mult = strings.TrimSuffix(t, suf.s), suf.m
			break
		}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a positive size", s)
	}
	const maxBody = 1<<31 - 1 - 4
	if n > maxBody/int64(mult) {
		return 0, fmt.Errorf("%q exceeds the 2 GiB protocol limit", s)
	}
	return int(n) * mult, nil
}
