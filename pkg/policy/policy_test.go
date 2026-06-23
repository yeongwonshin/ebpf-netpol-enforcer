package policy

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const sample = `
apiVersion: netpol.ebpf.dev/v1alpha1
kind: NetworkPolicy
metadata:
  name: test
spec:
  subject:
    type: process
    cgroupPath: /sys/fs/cgroup/ebpf-netpol/client
  direction: egress
  defaultAction: deny
  egress:
    - name: allow-http
      action: allow
      toCIDR: 10.200.1.20/32
      protocol: tcp
      ports: [8080]
`

func TestValidateAndCompile(t *testing.T) {
	var np NetworkPolicy
	if err := yaml.NewDecoder(strings.NewReader(sample)).Decode(&np); err != nil {
		t.Fatal(err)
	}
	if err := np.Validate(); err != nil {
		t.Fatal(err)
	}
	rules, err := Compile(&np, 12345)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 {
		t.Fatalf("len(rules) = %d, want 1", len(rules))
	}
	if rules[0].Protocol != 6 || rules[0].Port != 8080 || rules[0].Action != ActionAllow {
		t.Fatalf("unexpected compiled rule: %+v", rules[0])
	}
}
