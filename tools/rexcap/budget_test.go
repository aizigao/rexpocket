package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestTheMostRecentScrollbackIsKept(t *testing.T) {
	_, picture := snapshot(nil)
	newest := record(3, bytes.Repeat([]byte("new"), 100))
	old := record(3, bytes.Repeat([]byte("old"), 100))
	older := record(3, []byte("older"))
	image := record(9, make([]byte, 4096))
	live := []byte("live output")
	stream := bytes.Join([][]byte{picture, image, historyRecord(0, 3), newest, old, older, historyRecord(1, 0), finishRecord(), live}, nil)
	want := bytes.Join([][]byte{picture, historyRecord(0, 1), newest, historyRecord(1, 0), finishRecord(), live}, nil)
	for _, piece := range []int{1, 7, 64, len(stream)} {
		cutter := &snapshotCutter{budget: len(newest)}
		if got := run(t, cutter, stream, piece); !bytes.Equal(got, want) {
			t.Fatalf("piece %d: forwarded %d bytes, want %d", piece, len(got), len(want))
		}
	}
}

func historyRecord(key uint16, pages uint32) []byte {
	return record(tagHistory, binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint16(nil, key), pages))
}
