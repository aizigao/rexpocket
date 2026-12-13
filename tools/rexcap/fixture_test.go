package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// fixtureBytes reads a Ghostty snapshot fixture: hex bytes with a trailing offset comment per line.
func fixtureBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("no fixture at %s: %v", path, err)
	}
	var out []byte
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		for _, field := range fields {
			if field == "#" {
				break
			}
			byteValue, err := hex.DecodeString(field)
			if err != nil {
				t.Fatalf("fixture %s: %v", path, err)
			}
			out = append(out, byteValue...)
		}
	}
	return out
}

// TestRealFixtureIsCutAtReady runs a snapshot Ghostty itself wrote through the cutter: it must find
// READY, forward the picture byte for byte, and end the blob there.
func TestRealFixtureIsCutAtReady(t *testing.T) {
	stream := fixtureBytes(t, os.Getenv("SNAPSHOT_FIXTURE"))
	if len(stream) < envelopeBytes {
		t.Skip("no fixture")
	}

	cutter := &snapshotCutter{}
	got := run(t, cutter, stream, 1400)

	// What READY ends: the picture. Everything after it is scrollback, which is dropped.
	readyEnd := readyOffset(t, stream)
	picture := stream[:readyEnd]
	if !bytes.HasPrefix(got, picture) {
		t.Fatalf("forwarded bytes do not start with the picture of %d bytes", len(picture))
	}
	if !bytes.HasSuffix(got, finishRecord()) || len(got) >= len(stream) {
		t.Fatalf("expected a shorter snapshot with FINISH: %d -> %d", len(stream), len(got))
	}
	if len(stream)-len(picture) < 1 {
		t.Fatalf("the fixture carries no scrollback to cut")
	}
	t.Logf("cut %d bytes of %d, kept %d", len(stream)-len(picture), len(stream), len(got))
}

// readyOffset walks the fixture's records and returns the offset just past READY.
func readyOffset(t *testing.T, stream []byte) int {
	t.Helper()
	offset := envelopeBytes
	for offset+headerBytes <= len(stream) {
		tag := binary.LittleEndian.Uint16(stream[offset : offset+2])
		length := int(binary.LittleEndian.Uint32(stream[offset+2 : offset+6]))
		offset += headerBytes + length
		if tag == tagReady {
			return offset
		}
	}
	t.Fatalf("no READY record in the fixture")
	return 0
}
