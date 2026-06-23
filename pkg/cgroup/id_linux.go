//go:build linux

package cgroup

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// ID returns the cgroup inode/id used as the workload identity in this MVP.
// On cgroup v2 systems this is the practical user-space value to pair with
// bpf_get_current_cgroup_id() for local labs.
func ID(path string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, fmt.Errorf("stat cgroup path %q: %w", path, err)
	}
	return st.Ino, nil
}
