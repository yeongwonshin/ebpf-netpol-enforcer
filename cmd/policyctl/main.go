package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/example/ebpf-netpol-enforcer/pkg/policy"
	"github.com/example/ebpf-netpol-enforcer/pkg/rulekey"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "validate":
		validate(os.Args[2:])
	case "compile":
		compilePolicy(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func validate(args []string) {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	file := fs.String("f", "", "policy YAML file")
	_ = fs.Parse(args)
	mustFile(*file)

	np, err := policy.LoadFile(*file)
	if err != nil {
		fatal(err)
	}

	fmt.Printf("OK policy=%s subject=%s cgroupPath=%s default=%s rules=%d\n",
		np.Metadata.Name,
		np.Spec.Subject.Type,
		np.Spec.Subject.CgroupPath,
		np.Spec.DefaultAction,
		len(np.Spec.Egress),
	)
}

func compilePolicy(args []string) {
	fs := flag.NewFlagSet("compile", flag.ExitOnError)
	file := fs.String("f", "", "policy YAML file")
	cgroupID := fs.Uint64("cgroup-id", 0, "cgroup id to compile into the rule key")
	_ = fs.Parse(args)
	mustFile(*file)
	if *cgroupID == 0 {
		fatal(fmt.Errorf("-cgroup-id is required"))
	}

	np, err := policy.LoadFile(*file)
	if err != nil {
		fatal(err)
	}
	rules, err := policy.Compile(np, *cgroupID)
	if err != nil {
		fatal(err)
	}

	defaultAction, _ := policy.ParseAction(np.Spec.DefaultAction)
	fmt.Printf("policy=%s default=%s(%d) cgroup_id=%d\n", np.Metadata.Name, np.Spec.DefaultAction, defaultAction, *cgroupID)
	for i, r := range rules {
		fmt.Printf("[%02d] %-24s action=%-5s proto=%-3d port=%-5d cidr=%-18s key=%s\n",
			i,
			r.Name,
			r.ActionText,
			r.Protocol,
			r.Port,
			r.CIDR.String(),
			rulekey.Describe(r.Key),
		)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage:")
	fmt.Fprintln(os.Stderr, "  policyctl validate -f policy.yaml")
	fmt.Fprintln(os.Stderr, "  policyctl compile  -f policy.yaml -cgroup-id 12345")
}

func mustFile(file string) {
	if file == "" {
		fatal(fmt.Errorf("-f policy YAML is required"))
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
