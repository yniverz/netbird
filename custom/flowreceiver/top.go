package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

// topCommand prints the busiest (source, destination, protocol, port) pairs.
// -names takes a JSON object {"<ip>": "<name>"} to label addresses.
func topCommand(dataDir string, args []string) error {
	fs := flag.NewFlagSet("top", flag.ContinueOnError)
	since := fs.String("since", "1h", "duration, RFC 3339 time or unix ms")
	namesFile := fs.String("names", "", "JSON file mapping IP -> name")
	n := fs.Int("n", 25, "rows to print")
	if err := fs.Parse(args); err != nil {
		return err
	}
	names := map[string]string{}
	if *namesFile != "" {
		b, err := os.ReadFile(*namesFile)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &names); err != nil {
			return fmt.Errorf("%s: %w", *namesFile, err)
		}
	}
	label := func(ip string) string {
		if v, ok := names[ip]; ok {
			return v + " (" + ip + ")"
		}
		return ip
	}
	db, err := openStore(dataDir, true)
	if err != nil {
		return err
	}
	defer db.Close()
	from, to, err := timeRange(*since, "", time.Hour)
	if err != nil {
		return err
	}
	pairs, err := summarize(db, from, to, *n)
	if err != nil {
		return err
	}
	fmt.Printf("%-42s %-42s %-5s %6s %7s %7s %11s %11s\n", "source", "destination", "proto", "port", "starts", "drops", "sent", "back")
	for _, p := range pairs {
		port := "-"
		if p.DstPort != nil {
			port = fmt.Sprint(*p.DstPort)
		}
		fmt.Printf("%-42s %-42s %-5s %6s %7d %7d %11s %11s\n", label(p.SrcIP), label(p.DstIP), protoName(p.Protocol),
			port, p.Starts, p.Drops, bytesH(p.TxBytes), bytesH(p.RxBytes))
	}
	return nil
}

func protoName(p int) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmp6"
	}
	return fmt.Sprint(p)
}

func bytesH(b int64) string {
	switch {
	case b >= 1e9:
		return fmt.Sprintf("%.2f GB", float64(b)/1e9)
	case b >= 1e6:
		return fmt.Sprintf("%.2f MB", float64(b)/1e6)
	case b >= 1e3:
		return fmt.Sprintf("%.1f kB", float64(b)/1e3)
	}
	return fmt.Sprintf("%d B", b)
}
