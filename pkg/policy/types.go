package policy

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	ActionDeny  uint8 = 0
	ActionAllow uint8 = 1
)

type NetworkPolicy struct {
	APIVersion string     `yaml:"apiVersion"`
	Kind       string     `yaml:"kind"`
	Metadata   Metadata   `yaml:"metadata"`
	Spec       PolicySpec `yaml:"spec"`
}

type Metadata struct {
	Name      string            `yaml:"name"`
	Namespace string            `yaml:"namespace,omitempty"`
	Labels    map[string]string `yaml:"labels,omitempty"`
}

type PolicySpec struct {
	Subject       Subject `yaml:"subject"`
	Direction     string  `yaml:"direction"`
	DefaultAction string  `yaml:"defaultAction"`
	Egress        []Rule  `yaml:"egress"`
	Ingress       []Rule  `yaml:"ingress,omitempty"`
}

type Subject struct {
	Type       string            `yaml:"type"`
	Name       string            `yaml:"name,omitempty"`
	Namespace  string            `yaml:"namespace,omitempty"`
	CgroupPath string            `yaml:"cgroupPath"`
	PID        int               `yaml:"pid,omitempty"`
	Labels     map[string]string `yaml:"labels,omitempty"`
}

type Rule struct {
	Name     string   `yaml:"name"`
	Action   string   `yaml:"action"`
	ToCIDR   string   `yaml:"toCIDR"`
	Protocol string   `yaml:"protocol"`
	Ports    []uint16 `yaml:"ports"`
}

type CompiledRule struct {
	Name       string
	Action     uint8
	ActionText string
	Protocol   uint8
	Port       uint16
	CIDR       *net.IPNet
	CgroupID   uint64
	Key        []byte
}

func LoadFile(path string) (*NetworkPolicy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var np NetworkPolicy
	if err := yaml.Unmarshal(b, &np); err != nil {
		return nil, err
	}
	if err := np.Validate(); err != nil {
		return nil, err
	}
	return &np, nil
}

func (np *NetworkPolicy) Validate() error {
	if np.APIVersion == "" {
		return errors.New("apiVersion is required")
	}
	if np.Kind != "NetworkPolicy" {
		return fmt.Errorf("kind must be NetworkPolicy, got %q", np.Kind)
	}
	if np.Metadata.Name == "" {
		return errors.New("metadata.name is required")
	}
	if np.Spec.Subject.Type == "" {
		return errors.New("spec.subject.type is required")
	}
	if !oneOf(strings.ToLower(np.Spec.Subject.Type), "pod", "process", "cgroup") {
		return fmt.Errorf("unsupported subject type %q", np.Spec.Subject.Type)
	}
	if np.Spec.Subject.CgroupPath == "" {
		return errors.New("spec.subject.cgroupPath is required for the MVP resolver")
	}
	if np.Spec.Direction == "" {
		np.Spec.Direction = "egress"
	}
	if strings.ToLower(np.Spec.Direction) != "egress" {
		return fmt.Errorf("only egress direction is implemented in this MVP, got %q", np.Spec.Direction)
	}
	if np.Spec.DefaultAction == "" {
		np.Spec.DefaultAction = "allow"
	}
	if _, err := ParseAction(np.Spec.DefaultAction); err != nil {
		return fmt.Errorf("spec.defaultAction: %w", err)
	}
	if len(np.Spec.Egress) == 0 {
		return errors.New("at least one spec.egress rule is required")
	}
	for i := range np.Spec.Egress {
		if err := validateRule(np.Spec.Egress[i]); err != nil {
			return fmt.Errorf("spec.egress[%d]: %w", i, err)
		}
	}
	return nil
}

func validateRule(r Rule) error {
	if r.Name == "" {
		return errors.New("name is required")
	}
	if _, err := ParseAction(r.Action); err != nil {
		return fmt.Errorf("action: %w", err)
	}
	if r.ToCIDR == "" {
		return errors.New("toCIDR is required")
	}
	if _, _, err := ParseCIDR(r.ToCIDR); err != nil {
		return err
	}
	if _, err := ParseProtocol(r.Protocol); err != nil {
		return err
	}
	return nil
}

func ParseAction(s string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "allow":
		return ActionAllow, nil
	case "deny", "drop":
		return ActionDeny, nil
	default:
		return 0, fmt.Errorf("unsupported action %q", s)
	}
}

func ActionText(action uint8) string {
	if action == ActionAllow {
		return "allow"
	}
	return "deny"
}

func ParseProtocol(s string) (uint8, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "any" || s == "all" || s == "*" {
		return 0, nil
	}
	switch s {
	case "icmp":
		return 1, nil
	case "tcp":
		return 6, nil
	case "udp":
		return 17, nil
	default:
		return 0, fmt.Errorf("unsupported protocol %q", s)
	}
}

func ParseCIDR(s string) (net.IP, *net.IPNet, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		s += "/32"
	}
	ip, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
	}
	if ip.To4() == nil {
		return nil, nil, fmt.Errorf("only IPv4 CIDR is supported: %q", s)
	}
	return ip.To4(), ipNet, nil
}

func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}
