// Package proxydnsnames holds the DNS name each reverse-proxy cluster gets
// inside NetBird ([custom] private service alias).
//
// A private service's name is sent to peers as a CNAME to its cluster's name,
// and that name carries the A records of the cluster's connected proxy peers.
// NB_PROXY_DNS_NAMES on the netbird-server (management) container names it:
//
//	NB_PROXY_DNS_NAMES=proxy.example.com=proxy.mesh.example.net[,<cluster>=<name>...]
//
// A cluster without an entry gets a generated name (<hash>.nb-proxy.<apex>).
// Configured names are reserved: DNS records and zones under them are refused,
// so a hand-made record cannot shadow the generated one. Invalid entries are
// logged and ignored; the cluster then falls back to the generated name.
//
// Pick a name the clients send to NetBird's resolver anyway (below one of the
// account's zones is best) and that sits at least two labels below any zone
// with a wildcard record: the client's CNAME fallback swaps the first label
// for `*`.
package proxydnsnames

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/miekg/dns"
	log "github.com/sirupsen/logrus"
)

// Env is the environment variable read once by Get.
const Env = "NB_PROXY_DNS_NAMES"

// Names maps a proxy cluster (lower case, no trailing dot) to its DNS name
// (lower case, no trailing dot).
type Names map[string]string

var (
	once   sync.Once
	loaded Names
)

// Get returns the names from NB_PROXY_DNS_NAMES, parsed on first use.
func Get() Names {
	once.Do(func() {
		names, errs := Parse(os.Getenv(Env))
		for _, err := range errs {
			log.Errorf("%s: %v (entry ignored; the cluster gets a generated name)", Env, err)
		}
		if len(names) > 0 {
			log.Infof("%s: DNS names for proxy clusters: %v", Env, names)
		}
		loaded = names
	})
	return loaded
}

// Parse reads "<cluster>=<name>[,<cluster>=<name>...]". Valid entries are
// returned even when others fail.
func Parse(value string) (Names, []error) {
	names := Names{}
	var errs []error
	used := map[string]string{}
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		cluster, name, ok := strings.Cut(entry, "=")
		cluster, name = normalize(cluster), normalize(name)
		switch {
		case !ok || cluster == "" || name == "":
			errs = append(errs, fmt.Errorf("%q: want <cluster>=<name>", entry))
		case !validName(cluster):
			errs = append(errs, fmt.Errorf("%q: cluster %q is not a domain name", entry, cluster))
		case !validName(name) || dns.CountLabel(name) < 2:
			errs = append(errs, fmt.Errorf("%q: %q is not a domain name with at least two labels", entry, name))
		case names[cluster] != "":
			errs = append(errs, fmt.Errorf("%q: cluster %q named twice", entry, cluster))
		case used[name] != "":
			errs = append(errs, fmt.Errorf("%q: name %q already used by cluster %q", entry, name, used[name]))
		default:
			names[cluster] = name
			used[name] = cluster
		}
	}
	return names, errs
}

// ReservedBy reports which cluster reserves the given record or zone name:
// the cluster's name itself, or the wildcard one label above it (that
// wildcard would answer the name's AAAA through the client's CNAME fallback).
func (n Names) ReservedBy(name string) (cluster, reserved string, ok bool) {
	name = normalize(name)
	for c, r := range n {
		if name == r {
			return c, r, true
		}
		if _, parent, found := strings.Cut(r, "."); found && name == "*."+parent {
			return c, r, true
		}
	}
	return "", "", false
}

// CheckRecordName returns an error when a DNS record or zone may not use name.
func (n Names) CheckRecordName(name string) error {
	if c, r, ok := n.ReservedBy(name); ok {
		if normalize(name) == r {
			return fmt.Errorf("%s is reserved: management publishes it as the DNS name of reverse-proxy cluster %s (%s)", r, c, Env)
		}
		return fmt.Errorf("%s would shadow %s, the DNS name of reverse-proxy cluster %s (%s)", normalize(name), r, c, Env)
	}
	return nil
}

func normalize(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func validName(s string) bool {
	_, ok := dns.IsDomainName(s)
	return ok && !strings.Contains(s, "*") && !strings.Contains(s, " ")
}

// Override replaces the names for tests; call the returned func to restore.
func Override(n Names) (restore func()) {
	Get()
	prev := loaded
	loaded = n
	return func() { loaded = prev }
}
