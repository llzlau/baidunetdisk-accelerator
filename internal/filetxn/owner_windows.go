//go:build windows

package filetxn

import "os"

func fileOwner(os.FileInfo) (int, int) { return -1, -1 }

func setOwner(string, int, int) error { return nil }

func syncDir(string) error { return nil }
