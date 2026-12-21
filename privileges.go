package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const keptCapabilities = 1<<unix.CAP_SETUID | 1<<unix.CAP_SETGID

func dropFromBoundingSet(capabilities ...uintptr) error {
	for _, c := range capabilities {
		if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_CAPBSET_DROP, c, 0); errno != 0 {
			return fmt.Errorf("drop capability %d (the container needs SETPCAP): %w", c, errno)
		}
	}
	return nil
}

func dropPrivileges(noNewPrivileges bool) error {
	if noNewPrivileges {
		if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); errno != 0 {
			return fmt.Errorf("set no-new-privileges: %w", errno)
		}
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{{Effective: keptCapabilities, Permitted: keptCapabilities}}
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return fmt.Errorf("drop capabilities: %w", errno)
	}
	return nil
}

func killGroup(pgid, uid int) error {
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if uid != 0 {
		err = killGroupAs(pgid, uid)
	}
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

func killGroupAs(pgid, uid int) error {
	const unchanged = ^uintptr(0)
	runtime.LockOSThread()
	if _, _, errno := syscall.RawSyscall(syscall.SYS_SETRESUID, unchanged, uintptr(uid), unchanged); errno != 0 {
		runtime.UnlockOSThread()
		return errno
	}
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if _, _, errno := syscall.RawSyscall(syscall.SYS_SETRESUID, unchanged, 0, unchanged); errno == 0 {
		runtime.UnlockOSThread()
	}
	return err
}
