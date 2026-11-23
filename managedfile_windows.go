//go:build windows

package main

import "os"

func copyOwner(src string, dst *os.File) {}
