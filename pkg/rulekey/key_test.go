package rulekey

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuild(t *testing.T) {
	key, err := Build(0x0102030405060708, 6, 8080, net.IPv4(10, 0, 0, 1), 24)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != KeySize {
		t.Fatalf("key size = %d, want %d", len(key), KeySize)
	}
	if got := binary.LittleEndian.Uint32(key[0:4]); got != 112 {
		t.Fatalf("prefix = %d, want 112", got)
	}
	if got := binary.BigEndian.Uint64(key[4:12]); got != 0x0102030405060708 {
		t.Fatalf("cgroup id = %#x", got)
	}
	if key[12] != 6 {
		t.Fatalf("protocol = %d", key[12])
	}
	if got := binary.BigEndian.Uint16(key[13:15]); got != 8080 {
		t.Fatalf("port = %d", got)
	}
}
