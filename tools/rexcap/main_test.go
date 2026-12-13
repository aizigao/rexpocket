package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// TestMain keeps the log lines the tests produce out of the real state file: a test run is not a
// connection, and a diagnostic log that mixes them cannot be read.
func TestMain(m *testing.M) {
	logPath := filepath.Join(os.TempDir(), "rexcap-test.log")
	_ = os.Setenv("REXCAP_LOG", logPath)
	code := m.Run()
	_ = os.Remove(logPath)
	os.Exit(code)
}

// record builds one record of a snapshot: its header, the CRC of everything it covers, its payload.
func record(tag uint16, payload []byte) []byte {
	out := make([]byte, headerBytes+len(payload))
	binary.LittleEndian.PutUint16(out[0:2], tag)
	binary.LittleEndian.PutUint32(out[2:6], uint32(len(payload)))
	copy(out[headerBytes:], payload)
	crc := crc32.Update(0, castagnoli, out[:6])
	crc = crc32.Update(crc, castagnoli, payload)
	binary.LittleEndian.PutUint32(out[6:10], crc)
	return out
}

// snapshot builds a stream the way Rex writes one: the envelope, the picture, READY, the scrollback
// and FINISH.
func snapshot(scrollback []byte) (stream, picture []byte) {
	var envelope bytes.Buffer
	envelope.Write(magic)
	_ = binary.Write(&envelope, binary.LittleEndian, uint16(snapshotVersion))

	var whole bytes.Buffer
	picture = append(picture, envelope.Bytes()...)
	whole.Write(envelope.Bytes())
	for _, part := range [][]byte{
		record(1, []byte("terminal")),
		record(2, []byte("screen")),
		record(3, []byte("a page")),
		record(7, []byte("continuation")),
		record(tagReady, nil),
	} {
		picture = append(picture, part...)
		whole.Write(part)
	}
	whole.Write(historyRecord(0, 1))
	whole.Write(record(3, scrollback))
	whole.Write(record(tagFinish, nil))
	return whole.Bytes(), picture
}

// run feeds a stream to a cutter in fixed-size pieces, the way frames arrive, and returns everything
// it forwarded.
func run(t *testing.T, cutter *snapshotCutter, stream []byte, piece int) []byte {
	t.Helper()
	var out, forwarded []byte
	for start := 0; start < len(stream); start += piece {
		end := min(start+piece, len(stream))
		out = cutter.apply(out[:0], stream[start:end])
		forwarded = append(forwarded, out...)
	}
	return forwarded
}

// TestScrollbackIsCutAndTheBlobEndsAtTheCut is the behaviour this exists for: the picture arrives,
// the scrollback does not, and the blob ends there with a FINISH the app accepts.
func TestScrollbackIsCutAndTheBlobEndsAtTheCut(t *testing.T) {
	stream, picture := snapshot(bytes.Repeat([]byte("scrollback"), 4096))
	for _, piece := range []int{1, 7, 64, 1 << 20} {
		cutter := &snapshotCutter{}
		got := run(t, cutter, stream, piece)
		want := append(append([]byte{}, picture...), append(historyRecord(0, 0), finishRecord()...)...)
		if !bytes.Equal(got, want) {
			t.Fatalf("piece %d: forwarded %d bytes, want %d", piece, len(got), len(want))
		}
		if !bytes.HasSuffix(got, finishRecord()) {
			t.Fatalf("piece %d: the blob does not end with a finish record", piece)
		}
		// The blob ended at the cut, so what follows is judged on its own: a second blob is cut
		// again, and the program's output is recognised by its first bytes.
		if cutter.phase != phaseOutput {
			t.Fatalf("piece %d: phase %d after the cut", piece, cutter.phase)
		}
	}
}

// TestOutputAfterTheSnapshotPassesThrough: once the blob is over, the same channel carries the
// program's own output, and none of it may be touched.
func TestOutputAfterTheSnapshotPassesThrough(t *testing.T) {
	stream, picture := snapshot(bytes.Repeat([]byte("scrollback"), 4096))
	live := []byte("\x1b[2Jhello, still here\n")

	cutter := &snapshotCutter{}
	got := run(t, cutter, append(stream, live...), 13)
	want := append(append(append([]byte{}, picture...), append(historyRecord(0, 0), finishRecord()...)...), live...)
	if !bytes.Equal(got, want) {
		t.Fatalf("forwarded %d bytes, want %d", len(got), len(want))
	}
}

// TestScrollbackWithinBudgetIsForwarded: with a budget that covers it, the scrollback goes out as it
// is and so does the real FINISH - nothing is invented.
func TestScrollbackWithinBudgetIsForwarded(t *testing.T) {
	scrollback := bytes.Repeat([]byte("scrollback"), 8)
	stream, _ := snapshot(scrollback)

	cutter := &snapshotCutter{budget: headerBytes + len(scrollback)}
	if got := run(t, cutter, stream, 11); !bytes.Equal(got, stream) {
		t.Fatalf("forwarded %d bytes, want the whole stream of %d", len(got), len(stream))
	}
}

// TestPlainOutputIsUntouched: a stream that is not a snapshot has nothing to cut, and every byte of
// it is the app's.
func TestPlainOutputIsUntouched(t *testing.T) {
	live := []byte("just output, no snapshot here\n")
	cutter := &snapshotCutter{}
	if got := run(t, cutter, live, 3); !bytes.Equal(got, live) {
		t.Fatalf("forwarded %q, want %q", got, live)
	}
}

// TestFinishRecordIsWhatTheFormatAsksFor: the header alone, with the CRC of the six bytes before it.
func TestFinishRecordIsWhatTheFormatAsksFor(t *testing.T) {
	finish := finishRecord()
	if len(finish) != headerBytes {
		t.Fatalf("finish record is %d bytes, want %d", len(finish), headerBytes)
	}
	if tag := binary.LittleEndian.Uint16(finish[0:2]); tag != tagFinish {
		t.Fatalf("finish record has tag %d", tag)
	}
	if length := binary.LittleEndian.Uint32(finish[2:6]); length != 0 {
		t.Fatalf("finish record carries %d bytes", length)
	}
	want := crc32.Update(0, castagnoli, finish[:6])
	if got := binary.LittleEndian.Uint32(finish[6:10]); got != want {
		t.Fatalf("finish record has CRC %#x, want %#x", got, want)
	}
}

// TestBinaryFrameIsBinary: the app rejects a frame whose opcode is not binary, so the header the relay
// writes is part of the contract.
func TestBinaryFrameIsBinary(t *testing.T) {
	for _, payload := range [][]byte{{}, {'a'}, make([]byte, 200), make([]byte, 70000)} {
		var buf bytes.Buffer
		if err := writeFrame(&buf, payload); err != nil {
			t.Fatal(err)
		}
		frame := buf.Bytes()
		if frame[0] != 0x82 {
			t.Fatalf("payload of %d bytes: first byte is %#x, want 0x82 (FIN and binary)", len(payload), frame[0])
		}
		length := int(frame[1] & 0x7f)
		header := 2
		switch length {
		case 126:
			length = int(binary.BigEndian.Uint16(frame[2:4]))
			header = 4
		case 127:
			length = int(binary.BigEndian.Uint64(frame[2:10]))
			header = 10
		}
		if length != len(payload) {
			t.Fatalf("payload of %d bytes: frame says %d", len(payload), length)
		}
		if !bytes.Equal(frame[header:], payload) {
			t.Fatalf("payload of %d bytes: body differs", len(payload))
		}
	}
}

func TestRequestDropsCompressionExtension(t *testing.T) {
	request := "GET /api/data HTTP/1.1\r\n" +
		"Host: rex\r\n" +
		"Sec-WebSocket-Protocol: rex.data.terminal.v1\r\n" +
		"X-Rexcap-Fresh: 1\r\n" +
		"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n" +
		"\r\n" +
		"body"
	var terminal atomic.Uint32
	var out bytes.Buffer
	reader := &requestSniffer{r: strings.NewReader(request), terminal: &terminal}
	if _, err := io.Copy(&out, reader); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, "permessage-deflate") {
		t.Fatalf("the extension reached Rex: %q", got)
	}
	if !strings.Contains(got, "Sec-WebSocket-Protocol: rex.data.terminal.v1\r\n") {
		t.Fatalf("a header it does not touch was lost: %q", got)
	}
	if !strings.HasSuffix(got, "\r\n\r\nbody") {
		t.Fatalf("the head or the body behind it was reworded: %q", got)
	}
	if terminal.Load() == 0 {
		t.Fatal("the terminal stream was not recognised")
	}
}

func TestTerminalWithoutOptInKeepsCompression(t *testing.T) {
	request := "GET /api/data HTTP/1.1\r\nSec-WebSocket-Protocol: rex.data.terminal.v1\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
	var terminal atomic.Uint32
	got, err := io.ReadAll(&requestSniffer{r: strings.NewReader(request), terminal: &terminal})
	if err != nil || string(got) != request || terminal.Load() != 0 {
		t.Fatalf("non-opted-in terminal request changed: %q, err=%v", got, err)
	}
}

func TestRelayAdvertisesFreshReconnectOnlyWhenFiltering(t *testing.T) {
	const upstream = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
	for _, optIn := range []bool{false, true} {
		var terminal atomic.Uint32
		if optIn {
			terminal.Store(1)
		}
		var got bytes.Buffer
		t.Setenv("HOME", t.TempDir())
		t.Setenv("REXCAP_CAPTURE", "")
		relayResponse(strings.NewReader(upstream), &got, &terminal, 524288)
		want := upstream
		if optIn {
			want = strings.TrimSuffix(upstream, "\r\n") + "X-Rexcap-Fresh: 1\r\n\r\n"
		}
		if got.String() != want {
			t.Fatalf("optIn=%v: got %q, want %q", optIn, &got, want)
		}
	}
}

func TestRequestKeepsItsTerminatorWhenUntouched(t *testing.T) {
	request := "GET /api/version HTTP/1.1\r\nHost: rex\r\n\r\n"
	var terminal atomic.Uint32
	var out bytes.Buffer
	reader := &requestSniffer{r: strings.NewReader(request), terminal: &terminal}
	if _, err := io.Copy(&out, reader); err != nil {
		t.Fatal(err)
	}
	if out.String() != request {
		t.Fatalf("a request this proxy does not understand was reworded: %q", out.String())
	}
	if terminal.Load() != 0 {
		t.Fatal("a plain request was taken for the terminal stream")
	}
}

// TestRelayLeavesTheNonceAloneAndCutsTheSnapshot is the shape of a real connection: the channel opens
// with the server's nonce in a message of its own, the pane's bytes begin in the next one, and the
// scrollback is dropped from there.
func TestRelayLeavesTheNonceAloneAndCutsTheSnapshot(t *testing.T) {
	nonce := []byte{0x81, 0xe0, 0x96, 0xbb, 0xa5, 0x67, 0x9e, 0x58}
	stream, picture := snapshot(bytes.Repeat([]byte("scrollback"), 4096))

	var wire bytes.Buffer
	_ = writeFrame(&wire, nonce)
	// The pane's bytes arrive in frames of their own, the way Rex sends them.
	for start := 0; start < len(stream); start += 4096 {
		_ = writeFrame(&wire, stream[start:min(start+4096, len(stream))])
	}

	var relayed bytes.Buffer
	relayWebSocket(bufio.NewReader(&wire), &relayed, 0, false, false)

	var got []byte
	reader := bufio.NewReader(&relayed)
	for {
		body, err := readMessage(reader)
		if err != nil {
			break
		}
		got = append(got, body...)
	}
	// The nonce is a message of its own, and every message after it is joined for comparison.
	if !bytes.HasPrefix(got, nonce) {
		t.Fatalf("the nonce was reworded: % x", got[:min(8, len(got))])
	}
	rest := got[len(nonce):]
	if !bytes.HasPrefix(rest, picture) {
		t.Fatalf("the picture did not survive: %d bytes forwarded", len(rest))
	}
	if !bytes.HasSuffix(rest, finishRecord()) {
		t.Fatal("the blob does not end with a finish record")
	}
	if len(rest) != len(picture)+len(historyRecord(0, 0))+len(finishRecord()) {
		t.Fatalf("forwarded %d bytes past the nonce, want %d", len(rest), len(picture)+len(historyRecord(0, 0))+len(finishRecord()))
	}
}

// readMessage takes one binary message out of a relayed stream.
func readMessage(r *bufio.Reader) ([]byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	if head[0]&0x0f != 0x2 {
		return nil, errNotBinary
	}
	length := int64(head[1] & 0x7f)
	if length == 126 {
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		length = int64(binary.BigEndian.Uint16(b[:]))
	} else if length == 127 {
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		length = int64(binary.BigEndian.Uint64(b[:]))
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

var errNotBinary = errors.New("not a binary message")

func TestSnapshotMagicInLiveOutputIsUntouched(t *testing.T) {
	first, picture := snapshot(bytes.Repeat([]byte("scrollback"), 4096))
	second, _ := snapshot(bytes.Repeat([]byte("more"), 4096))
	live := []byte("a prompt, no snapshot: $ \x1b[0m")

	cutter := &snapshotCutter{}
	got := run(t, cutter, append(append(append([]byte{}, first...), live...), second...), 97)
	want := append(append([]byte{}, picture...), append(historyRecord(0, 0), finishRecord()...)...)
	want = append(want, live...)
	want = append(want, second...)
	if !bytes.Equal(got, want) {
		t.Fatalf("forwarded %d bytes, want %d", len(got), len(want))
	}
}

// TestLiveOutputIsNotHeld: a keystroke's echo may arrive alone, and it cannot be a snapshot once its
// first byte disagrees with the magic, so it goes out at once.
func TestLiveOutputIsNotHeld(t *testing.T) {
	for _, first := range [][]byte{{'a'}, {'\x1b'}, []byte("0123456789")} {
		cutter := &snapshotCutter{}
		got := cutter.apply(nil, first)
		if !bytes.Equal(got, first) {
			t.Fatalf("%q was held: forwarded %q", first, got)
		}
	}
}
