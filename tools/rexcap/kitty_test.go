package main

import (
	"bytes"
	"testing"
)

func TestDataSaverDropsKittyAcrossFrames(t *testing.T) {
	stream, _ := snapshot([]byte("history"))
	other := "\x1b]0;title\x07\x1b_rex1;123;message\x1b\\"
	live := "hello" + other + "\x1b_Gm=1;chunk\x1b\\" + "\x1b_Gm=0;last\x1b\\" + "世界\x1b[0m"
	want := append(append([]byte{}, stream...), []byte("hello"+other+"世界\x1b[0m")...)
	for _, size := range []int{1, 2, 7, 64, 8192} {
		input := append(append([]byte{}, stream...), []byte(live)...)
		for _, skip := range []bool{false, true} {
			expected := input
			if skip {
				expected = want
			}
			if got := run(t, &snapshotCutter{budget: 512, skipGraphics: skip}, input, size); !bytes.Equal(got, expected) {
				t.Fatalf("size %d, enabled=%v: got %q, want %q", size, skip, got, expected)
			}
		}
	}
}
