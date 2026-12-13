package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"testing"
)

// TestReplayStream replays a stream captured with REXCAP_STREAM and prints what the cutter did with
// it, record by record: the log line alone cannot say which record ended the blob.
func TestReplayStream(t *testing.T) {
	path := os.Getenv("REPLAY_STREAM")
	if path == "" {
		t.Skip("REPLAY_STREAM not set")
	}
	stream, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	budget := 0
	if n, err := strconv.Atoi(os.Getenv("REPLAY_BUDGET")); err == nil {
		budget = n
	}
	cutter := &snapshotCutter{budget: budget}
	var out []byte
	last := cutter.phase
	for start := 0; start < len(stream); start += 65536 {
		end := min(start+65536, len(stream))
		emitted := cutter.apply(nil, stream[start:end])
		out = append(out, emitted...)
		if cutter.phase != last {
			fmt.Printf("phase %d -> %d at offset %d (out=%d)\n", last, cutter.phase, start, len(out))
			last = cutter.phase
		}
	}
	inEnd := replayFinishOffset(t, stream)
	outEnd := replayFinishOffset(t, out)
	filtered := run(t, &snapshotCutter{budget: budget, skipGraphics: true}, stream, 65536)
	filteredEnd := replayFinishOffset(t, filtered)
	if !bytes.Equal(filtered[:filteredEnd], out[:outEnd]) {
		t.Fatal("data saver changed the snapshot")
	}
	if bytes.Contains(stream[inEnd:], []byte{0x1b, '_', 'G'}) && bytes.Contains(filtered[filteredEnd:], []byte{0x1b, '_', 'G'}) {
		t.Fatal("Kitty graphics survived data saver")
	}
	t.Logf("post-FINISH with data saver: %d -> %d bytes", len(stream)-inEnd, len(filtered)-filteredEnd)
	if !bytes.Equal(out[outEnd:], stream[inEnd:]) {
		t.Fatalf("post-FINISH output changed: got %d bytes, want %d", len(out)-outEnd, len(stream)-inEnd)
	}
	t.Logf("snapshot: %d -> %d bytes; post-FINISH: %d bytes unchanged", inEnd, outEnd, len(stream)-inEnd)
	fmt.Printf("stream=%d out=%d kept=%d spent=%d records=%v\n", len(stream), len(out), cutter.kept, cutter.spent, cutter.trace)
}

func replayFinishOffset(t *testing.T, stream []byte) int {
	t.Helper()
	if len(stream) < envelopeBytes || !bytes.HasPrefix(stream, magic) {
		t.Fatal("missing snapshot envelope")
	}
	for i := envelopeBytes; len(stream)-i >= headerBytes; {
		tag := binary.LittleEndian.Uint16(stream[i:])
		length := int(binary.LittleEndian.Uint32(stream[i+2:]))
		i += headerBytes
		if length > len(stream)-i {
			break
		}
		i += length
		if tag == tagFinish {
			return i
		}
	}
	t.Fatal("missing complete FINISH record")
	return 0
}
