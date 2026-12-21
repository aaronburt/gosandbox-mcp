package main

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	sudoFile = "/etc/sudoers.d/sandbox"
	sudoRule = sandboxUser + " ALL=(ALL:ALL) NOPASSWD:ALL\n"
)

func prepareWorkspace(workspace string, uid int) error {
	if err := os.Chown(workspace, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(workspace, 0o755); err != nil {
		return err
	}
	if err := makeTempDir(filepath.Join(workspace, ".tmp")); err != nil {
		return err
	}
	return os.Chown(workspace, uid, uid)
}

func makeTempDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil && !info.IsDir() {
		if err := os.Remove(dir); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := os.Lchown(dir, 0, 0); err != nil {
		return err
	}
	return os.Chmod(dir, os.ModeSticky|0o777)
}

func closeSharedMounts() error {
	err := os.Remove("/dev/shm")
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		err = os.Symlink("/tmp", "/dev/shm")
	} else {
		err = os.Chmod("/dev/shm", 0o755)
	}
	if err != nil {
		return err
	}
	if err := os.Chmod("/dev/mqueue", 0o755); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func warnIfRootIsWritable() {
	var root syscall.Statfs_t
	if err := syscall.Statfs("/", &root); err == nil && root.Flags&unix.ST_RDONLY == 0 {
		log.Print("warning: the root filesystem is writable, so secure mode relies on file permissions alone: run the container read-only")
	}
}

func allowSudo() error {
	set, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil {
		return err
	}
	if set != 0 {
		return errors.New("SECURE_MODE=false needs no-new-privileges turned off for the container")
	}
	if err := os.Remove(sudoFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.WriteFile(sudoFile, []byte(sudoRule), 0o440)
}
