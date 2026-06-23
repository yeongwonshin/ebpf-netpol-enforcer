package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -cc clang netpol ../../bpf/netpol.bpf.c -- -I../../bpf -I/usr/include

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/example/ebpf-netpol-enforcer/pkg/cgroup"
	"github.com/example/ebpf-netpol-enforcer/pkg/policy"
)

type ruleValue struct {
	Action  uint8
	Pad     [7]byte
	Packets uint64
	Bytes   uint64
}

func main() {
	policyPath := flag.String("policy", "", "policy YAML file")
	cgroupPathOverride := flag.String("cgroup-path", "", "cgroup path to attach to; overrides spec.subject.cgroupPath")
	printCounters := flag.Bool("print-counters", false, "periodically print rule hit counters")
	counterInterval := flag.Duration("counter-interval", 2*time.Second, "counter print interval")
	flag.Parse()

	if *policyPath == "" {
		fatal(errors.New("-policy is required"))
	}

	np, err := policy.LoadFile(*policyPath)
	if err != nil {
		fatal(err)
	}

	cgroupPath := np.Spec.Subject.CgroupPath
	if *cgroupPathOverride != "" {
		cgroupPath = *cgroupPathOverride
	}

	cgroupID, err := cgroup.ID(cgroupPath)
	if err != nil {
		fatal(err)
	}

	compiled, err := policy.Compile(np, cgroupID)
	if err != nil {
		fatal(err)
	}

	defaultAction, err := policy.ParseAction(np.Spec.DefaultAction)
	if err != nil {
		fatal(err)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		fatal(fmt.Errorf("remove memlock: %w", err))
	}

	var objs netpolObjects
	if err := loadNetpolObjects(&objs, nil); err != nil {
		fatal(fmt.Errorf("load BPF objects: %w", err))
	}
	defer objs.Close()

	cgLink, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInetEgress,
		Program: objs.EnforceEgress,
	})
	if err != nil {
		fatal(fmt.Errorf("attach cgroup egress program to %s: %w", cgroupPath, err))
	}
	defer cgLink.Close()

	if err := objs.DefaultActions.Put(cgroupID, defaultAction); err != nil {
		fatal(fmt.Errorf("put default action: %w", err))
	}

	for _, r := range compiled {
		value := ruleValue{Action: r.Action}
		if err := objs.PolicyRules.Put(r.Key, value); err != nil {
			fatal(fmt.Errorf("put rule %q: %w", r.Name, err))
		}
	}

	fmt.Printf("attached policy=%s cgroupPath=%s cgroupID=%d rules=%d default=%s\n",
		np.Metadata.Name, cgroupPath, cgroupID, len(compiled), np.Spec.DefaultAction)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *printCounters {
		printCounterLoop(ctx, objs.PolicyRules, compiled, *counterInterval)
		return
	}

	<-ctx.Done()
}

func printCounterLoop(ctx context.Context, rulesMap *ebpf.Map, rules []policy.CompiledRule, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	printOnce := func() {
		fmt.Println("--- counters ---")
		for _, r := range rules {
			var v ruleValue
			if err := rulesMap.Lookup(r.Key, &v); err != nil {
				fmt.Printf("rule=%s lookup_error=%v\n", r.Name, err)
				continue
			}
			fmt.Printf("rule=%-24s action=%-5s proto=%-3d port=%-5d cidr=%-18s packets=%d bytes=%d\n",
				r.Name, r.ActionText, r.Protocol, r.Port, r.CIDR.String(), v.Packets, v.Bytes)
		}
	}

	printOnce()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			printOnce()
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
