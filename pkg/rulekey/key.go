package rulekey

import (
	"encoding/binary"
	"fmt"
	"net"
)

const (
	CgroupBits    = 64
	ProtocolBits  = 8
	DPortBits     = 16
	IPv4Bits      = 32
	MaxPrefixBits = CgroupBits + ProtocolBits + DPortBits + IPv4Bits
	KeySize       = 19
)

// Build returns the byte representation expected by the BPF LPM trie key:
//
//	uint32 prefixlen + 15 bytes data
//
// The data section is big-endian encoded as:
//
//	cgroup_id(8) + protocol(1) + dport(2) + dst_ipv4(4)
func Build(cgroupID uint64, protocol uint8, port uint16, ip net.IP, cidrPrefix int) ([]byte, error) {
	ipv4 := ip.To4()
	if ipv4 == nil {
		return nil, fmt.Errorf("only IPv4 addresses are supported: %s", ip.String())
	}
	if cidrPrefix < 0 || cidrPrefix > IPv4Bits {
		return nil, fmt.Errorf("invalid IPv4 prefix length %d", cidrPrefix)
	}

	key := make([]byte, KeySize)
	binary.LittleEndian.PutUint32(key[0:4], uint32(CgroupBits+ProtocolBits+DPortBits+cidrPrefix))
	binary.BigEndian.PutUint64(key[4:12], cgroupID)
	key[12] = protocol
	binary.BigEndian.PutUint16(key[13:15], port)
	copy(key[15:19], ipv4)
	return key, nil
}

func Describe(key []byte) string {
	if len(key) != KeySize {
		return fmt.Sprintf("invalid-key-size:%d", len(key))
	}
	prefix := binary.LittleEndian.Uint32(key[0:4])
	cgid := binary.BigEndian.Uint64(key[4:12])
	proto := key[12]
	port := binary.BigEndian.Uint16(key[13:15])
	ip := net.IPv4(key[15], key[16], key[17], key[18])
	cidr := int(prefix) - CgroupBits - ProtocolBits - DPortBits
	return fmt.Sprintf("cgroup=%d proto=%d port=%d cidr=%s/%d", cgid, proto, port, ip.String(), cidr)
}
