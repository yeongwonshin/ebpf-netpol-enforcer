//go:build !linux

package cgroup

import "fmt"

func ID(path string) (uint64, error) {
	return 0, fmt.Errorf("cgroup ID lookup is only supported on Linux, path=%q", path)
}
