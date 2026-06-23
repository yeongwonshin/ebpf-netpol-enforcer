package policy

import (
	"fmt"

	"github.com/example/ebpf-netpol-enforcer/pkg/rulekey"
)

func Compile(np *NetworkPolicy, cgroupID uint64) ([]CompiledRule, error) {
	if err := np.Validate(); err != nil {
		return nil, err
	}

	compiled := make([]CompiledRule, 0, len(np.Spec.Egress))
	for _, r := range np.Spec.Egress {
		action, err := ParseAction(r.Action)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		protocol, err := ParseProtocol(r.Protocol)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		ip, ipNet, err := ParseCIDR(r.ToCIDR)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		prefixLen, _ := ipNet.Mask.Size()
		networkIP := ip.Mask(ipNet.Mask).To4()

		ports := r.Ports
		if len(ports) == 0 {
			ports = []uint16{0}
		}

		for _, port := range ports {
			key, err := rulekey.Build(cgroupID, protocol, port, networkIP, prefixLen)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.Name, err)
			}
			compiled = append(compiled, CompiledRule{
				Name:       r.Name,
				Action:     action,
				ActionText: ActionText(action),
				Protocol:   protocol,
				Port:       port,
				CIDR:       ipNet,
				CgroupID:   cgroupID,
				Key:        key,
			})
		}
	}
	return compiled, nil
}
