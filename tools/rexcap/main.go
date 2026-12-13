// Command rexcap cuts a Rex terminal snapshot down to a byte budget.
//
// It stands in front of `rex __internal dial-stdio`, the channel the app opens once per HTTP
// connection. The only body it touches is that of a `GET /api/data` WebSocket on the
// `rex.data.terminal.v1` subprotocol: that stream begins with a `GHOSTSNP` snapshot of the pane, and
// Rex sends the pane's whole scrollback in it, so over a slow link a large pane takes a long time to
// arrive and shows nothing until it does.
//
// The snapshot's records run TERMINAL, SCREEN and its PAGEs, KITTY, CONTINUATION, READY, then the
// HISTORY sequences, then FINISH. Everything up to READY is the picture; HISTORY is scrollback. This
// forwards the picture, spends at most --history bytes on scrollback, and where it stops it ends the
// blob with its own FINISH record, because the app's decoder takes everything after a FINISH as live
// output - so the marker has to go exactly where the cut is.
//
// Every other path, subprotocol and direction is passed through untouched, which is what makes it
// safe to stand in front of the whole rex binary.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// Where the real rex may live, in the order the app looks for it.
	realRexCandidates = "/usr/local/bin/rex:/usr/bin/rex"

	// A snapshot is a ten byte envelope - magic and a u16 version - and then records of a u16 tag,
	// a u32 payload length and a u32 CRC32C, each followed by its payload.
	envelopeBytes   = 10
	snapshotVersion = 1
	headerBytes     = 10

	// HISTORY carries one screen's scrollback: the manifest and its pages. READY separates the
	// picture from it, and FINISH ends the blob.
	tagHistory = 4
	tagReady   = 5
	tagFinish  = 6

	// The path and subprotocol of a pane's output; the rest of the Rex API uses neither.
	terminalPath     = "/api/data"
	terminalProtocol = "rex.data.terminal.v1"
)

var (
	magic      = []byte("GHOSTSNP")
	castagnoli = crc32.MakeTable(crc32.Castagnoli)
)

func main() {
	if !isDialStdio(os.Args) {
		// Every other use of rex - the CLI, an agent, a channel to another machine - is replaced by
		// the real binary, so this wrapper is invisible to them.
		real, err := realRex()
		if err != nil {
			fmt.Fprintf(os.Stderr, "rexcap: %v\n", err)
			os.Exit(127)
		}
		argv := append([]string{real}, os.Args[1:]...)
		if err := syscall.Exec(real, argv, os.Environ()); err != nil {
			fmt.Fprintf(os.Stderr, "rexcap: rex did not start: %v\n", err)
			os.Exit(127)
		}
		return
	}
	if err := filter(historyBudget(os.Args)); err != nil {
		fmt.Fprintf(os.Stderr, "rexcap: %v\n", err)
		os.Exit(1)
	}
}

// realRex finds the binary this one stands in front of. It may be installed in place of rex - that
// is the point - so its own path is skipped rather than called again.
func realRex() (string, error) {
	self, _ := os.Executable()
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	home, _ := os.UserHomeDir()
	candidates := strings.Split(realRexCandidates, ":")
	if home != "" {
		candidates = append([]string{filepath.Join(home, ".local", "bin", "rex")}, candidates...)
	}
	if fromPath, err := exec.LookPath("rex"); err == nil {
		candidates = append(candidates, fromPath)
	}
	for _, candidate := range candidates {
		if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
			candidate = resolved
		}
		if candidate == self {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("no rex found in %s", strings.Join(candidates, ":"))
}

// isDialStdio reports whether this call is the terminal transport.
func isDialStdio(args []string) bool {
	for i, arg := range args {
		if arg == "__internal" && i+1 < len(args) && args[i+1] == "dial-stdio" {
			return true
		}
	}
	return false
}

// historyBudget is how much scrollback may be forwarded: --history=n, else REXCAP_HISTORY, else
// none - the point of this is a pane that appears at once, and scrollback is what makes it slow.
func historyBudget(args []string) int {
	for i, arg := range args {
		value := ""
		switch {
		case strings.HasPrefix(arg, "--history="):
			value = arg[len("--history="):]
		case arg == "--history" && i+1 < len(args):
			value = args[i+1]
		}
		if value != "" {
			if n, err := strconv.Atoi(value); err == nil && n >= 0 {
				return n
			}
		}
	}
	if n, err := strconv.Atoi(os.Getenv("REXCAP_HISTORY")); err == nil && n >= 0 {
		return n
	}
	return 0
}

// filter runs rex and relays its channel with the terminal snapshot cut down.
func filter(budget int) error {
	real, err := realRex()
	if err != nil {
		return err
	}
	child := exec.Command(real, "__internal", "dial-stdio")
	toRex, err := child.StdinPipe()
	if err != nil {
		return err
	}
	fromRex, err := child.StdoutPipe()
	if err != nil {
		return err
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		return fmt.Errorf("rex did not start: %w", err)
	}

	// The request says whether this channel is a pane's output. It is read on its way in and left
	// alone on its way to Rex.
	var terminal atomic.Uint32
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(toRex, &requestSniffer{r: os.Stdin, terminal: &terminal})
		_ = toRex.Close()
	}()
	go func() {
		defer wg.Done()
		relayResponse(fromRex, os.Stdout, &terminal, budget)
	}()
	wg.Wait()

	err = child.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	}
	return err
}

// requestSniffer forwards the request while owning its head: reading it is what lets the proxy
// decide what Rex is asked for before the bytes reach it.
type requestSniffer struct {
	r        io.Reader
	terminal *atomic.Uint32
	// The head, until the blank line that ends it arrives.
	head []byte
	// Bytes still to be handed to the caller.
	pending []byte
	done    bool
}

// Read passes the request through, holding back its head until the blank line arrives so that the
// rewritable part can be changed before Rex sees it.
func (s *requestSniffer) Read(p []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	if s.done {
		return s.r.Read(p)
	}
	chunk := make([]byte, 32<<10)
	n, err := s.r.Read(chunk)
	if n > 0 {
		s.head = append(s.head, chunk[:n]...)
		if end := bytes.Index(s.head, []byte("\r\n\r\n")); end >= 0 {
			s.finish(s.head[:end], s.head[end+4:])
			return s.Read(p)
		}
		if len(s.head) > 64<<10 {
			s.finish(nil, nil)
			return s.Read(p)
		}
		if err == nil {
			// The head is still incomplete: there is nothing to hand over yet.
			return 0, nil
		}
	}
	return 0, err
}

// finish stores the head to forward - the request line and headers with the compression extension
// dropped - and whatever body arrived behind it.
func (s *requestSniffer) finish(head, body []byte) {
	s.done = true
	if !captureEnabled() {
		s.terminal.Store(terminalMode(string(head)))
	}
	s.pending = append(s.rewrite(head), body...)
	s.head = nil
}

// rewrite drops the permessage-deflate extension from a terminal upgrade request.
//
// Rex answers a compressed WebSocket stream, and a compressed stream has no record boundaries in
// it: a snapshot's history can only be dropped if the bytes are plain. Asking for no extension is
// the one place where that can be decided, and the pane pays for it in bandwidth, not in fidelity.
func (s *requestSniffer) rewrite(head []byte) []byte {
	if s.terminal.Load() == 0 {
		return append(append(make([]byte, 0, len(head)+4), head...), '\r', '\n', '\r', '\n')
	}
	out := make([]byte, 0, len(head)+2)
	text := string(head)
	for {
		line, rest, found := strings.Cut(text, "\r\n")
		name, value, splits := strings.Cut(line, ":")
		dropped := splits && strings.EqualFold(strings.TrimSpace(name), "Sec-WebSocket-Extensions") &&
			strings.Contains(strings.ToLower(value), "permessage-deflate")
		if !dropped {
			out = append(out, line...)
			out = append(out, '\r', '\n')
		} else {
			appendLog("request: dropped Sec-WebSocket-Extensions: " + strings.TrimSpace(value))
		}
		if !found {
			break
		}
		text = rest
	}
	out = append(out, '\r', '\n')
	return out
}

// isTerminalRequest tells a pane's output stream from the rest of the Rex API.
func captureEnabled() bool { return os.Getenv("REXCAP_CAPTURE") != "" }

func terminalMode(head string) uint32 {
	line, headers, _ := strings.Cut(head, "\r\n")
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[1] != terminalPath {
		return 0
	}
	var protocol bool
	var mode uint32
	for headers != "" {
		var field string
		field, headers, _ = strings.Cut(headers, "\r\n")
		name, value, ok := strings.Cut(field, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "sec-websocket-protocol":
			protocol = strings.TrimSpace(value) == terminalProtocol
		case "x-rexcap-fresh":
			switch strings.TrimSpace(value) {
			case "1":
				mode = 1
			case "2":
				mode = 2
			case "3":
				mode = 3
			}
		}
	}
	if protocol {
		return mode
	}
	return 0
}

// relayResponse copies Rex's answer, filtering the body of a pane's WebSocket.
func relayResponse(r io.Reader, w io.Writer, terminal *atomic.Uint32, budget int) {
	buffered := bufio.NewReaderSize(r, 64<<10)
	head, err := readHead(buffered)
	filtering := err == nil && terminal.Load() != 0 && isSwitchingProtocols(head)
	if filtering {
		head = append(head[:len(head)-2], "X-Rexcap-Fresh: 1\r\n"...)
		if terminal.Load() == 3 {
			head = append(head, "X-Rexcap-Encoding: gzip-frame-v1\r\n"...)
		}
		head = append(head, '\r', '\n')
	}
	if len(head) > 0 {
		if _, writeErr := w.Write(head); writeErr != nil {
			return
		}
	}
	if err != nil {
		return
	}
	if !filtering && !(captureEnabled() && isSwitchingProtocols(head)) {
		_, _ = io.Copy(w, buffered)
		return
	}
	// A capture run forwards the channel byte for byte and only records it, so the terminal stays
	// correct while the frames that the cut has to agree with are on disk to be replayed.
	if path := os.Getenv("REXCAP_CAPTURE"); path != "" {
		file, openErr := os.Create(path)
		if openErr == nil {
			defer file.Close()
			_, _ = io.Copy(io.MultiWriter(w, file), buffered)
			return
		}
	}
	if filtering {
		relayWebSocket(buffered, w, budget, terminal.Load() >= 2, terminal.Load() == 3)
	} else {
		_, _ = io.Copy(w, buffered)
	}
}

// readHead reads up to and including the blank line that ends a response head.
func readHead(r *bufio.Reader) ([]byte, error) {
	var head []byte
	for {
		line, err := r.ReadBytes('\n')
		head = append(head, line...)
		if err != nil {
			return head, err
		}
		if bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			return head, nil
		}
		if len(head) > 64<<10 {
			return head, errors.New("response head is too long")
		}
	}
}

// isSwitchingProtocols reports whether a response head opens a WebSocket.
func isSwitchingProtocols(head []byte) bool {
	line, _, _ := strings.Cut(string(head), "\r\n")
	fields := strings.Fields(line)
	return len(fields) >= 2 && fields[1] == "101"
}

// relayWebSocket copies frames, cutting the snapshot out of the pane's byte stream.
//
// Frames are read whole and what survives goes out again as one finished binary message per chunk -
// the only kind of message the app's listener reads. A message boundary means nothing to the
// terminal's decoder, which reads a byte stream, but a frame header that no longer matched its
// payload would break the reader.
func relayWebSocket(r *bufio.Reader, w io.Writer, budget int, skipGraphics, compressFrames bool) {
	cutter := &snapshotCutter{budget: budget, skipGraphics: skipGraphics}
	frames, in, out, decoded := 0, 0, 0, 0
	var reason error
	var wire bytes.Buffer
	deferred := io.TeeReader(r, &limited{buf: &wire, left: 4096})
	r = bufio.NewReaderSize(deferred, 64<<10)
	defer func() {
		cutter.log(budget, frames, in, out, decoded, compressFrames, reason)
		if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), ".local", "state", "rexcap.dump"), wire.Bytes(), 0o644); err != nil {
			return
		}
	}()
	var emitted []byte
	firstMessage := true
	for {
		// The frame's ending bit is not carried over: everything this relay sends is one finished
		// binary message. A message the app receives in pieces is joined by its own decoder - there is a
		// test for that - while a frame left unfinished would be.
		opcode, payload, raw, err := readFrame(r)
		if err != nil {
			reason = err
			return
		}
		frames++
		in += len(payload)
		if opcode != 0x2 && opcode != 0x0 {
			// Close, ping and pong belong to the connection, not to the pane; a text message is the data
			// protocol's own JSON. A continuation carries the pane's bytes and is cut like its first
			// frame.
			if _, err := w.Write(raw); err != nil {
				reason = err
				return
			}
			continue
		}
		if firstMessage {
			// The channel opens with the server's nonce, one small message of its own; the pane's
			// bytes begin with the message behind it. Cutting from the first byte would read the
			// nonce as the snapshot's magic and find nothing to cut.
			firstMessage = false
			if err := writeFrame(w, payload); err != nil {
				reason = err
				return
			}
			out += len(payload)
			decoded += len(payload)
			continue
		}
		if streamPath := os.Getenv("REXCAP_STREAM"); streamPath != "" {
			if file, err := os.OpenFile(streamPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
				_, _ = file.Write(payload)
				_ = file.Close()
			}
		}
		emitted = cutter.apply(emitted[:0], payload)
		if len(emitted) == 0 {
			continue
		}
		wirePayload := emitted
		if compressFrames {
			wirePayload = encodeSaverFrame(emitted)
		}
		if err := writeFrame(w, wirePayload); err != nil {
			reason = err
			return
		}
		out += len(wirePayload)
		decoded += len(emitted)
	}
}

// Savings apply to the phone link; WELCOME and control frames keep their original format.
func encodeSaverFrame(data []byte) []byte {
	if len(data) >= 1024 {
		var encoded bytes.Buffer
		encoded.WriteByte(1)
		w, _ := gzip.NewWriterLevel(&encoded, gzip.BestSpeed)
		_, _ = w.Write(data)
		_ = w.Close()
		if encoded.Len() < len(data)+1 {
			return encoded.Bytes()
		}
	}
	return append([]byte{0}, data...)
}

// limited copies at most left bytes of what it reads, for a diagnostic dump of the wire.
type limited struct {
	buf  *bytes.Buffer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.left > 0 {
		n := min(l.left, len(p))
		l.buf.Write(p[:n])
		l.left -= n
	}
	return len(p), nil
}

// readFrame reads one server frame: its opcode, its payload and the bytes it arrived as.
func readFrame(r *bufio.Reader) (opcode byte, payload, raw []byte, err error) {
	var head [2]byte
	if _, err = io.ReadFull(r, head[:]); err != nil {
		return 0, nil, nil, err
	}
	opcode = head[0] & 0x0f
	length := int64(head[1] & 0x7f)
	// The bytes that carry the length, and the masking key if there is one, are read once, into the
	// frame: reading them twice is what shifts every payload by their size.
	extra := 0
	switch length {
	case 126:
		extra = 2
	case 127:
		extra = 8
	}
	if head[1]&0x80 != 0 {
		// A server does not mask what it sends; if one does, the mask still comes along so the
		// bytes decode.
		extra += 4
	}
	raw = make([]byte, 2+extra)
	copy(raw, head[:])
	if extra > 0 {
		if _, err = io.ReadFull(r, raw[2:]); err != nil {
			return 0, nil, nil, err
		}
	}
	switch length {
	case 126:
		length = int64(binary.BigEndian.Uint16(raw[2:4]))
	case 127:
		length = int64(binary.BigEndian.Uint64(raw[2:10]))
	}
	if length < 0 || length > 1<<28 {
		return 0, nil, nil, fmt.Errorf("frame of %d bytes", length)
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, nil, nil, err
	}
	raw = append(raw, payload...)
	return opcode, payload, raw, nil
}

// writeFrame sends bytes to the app as one finished binary message.
//
// The first byte carries the ending bit and the binary opcode together: 0x82. Sending 0x80 instead,
// which looks similar, is a continuation frame with no message to continue and the app answers
// "Unknown opcode: 0".
func writeFrame(w io.Writer, payload []byte) error {
	head := []byte{0x82, 0}
	switch {
	case len(payload) < 126:
		head[1] = byte(len(payload))
	case len(payload) <= 0xffff:
		head[1] = 126
		head = binary.BigEndian.AppendUint16(head, uint16(len(payload)))
	default:
		head[1] = 127
		head = binary.BigEndian.AppendUint64(head, uint64(len(payload)))
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// The phases of the pane's stream: what the first ten bytes have not yet said, the snapshot's
// records, the scrollback being weighed against the budget, a dropped record's payload being
// discarded, and the program's own output once the blob is over.
const (
	phaseUndecided = iota
	phaseSnapshot
	phaseScrollback
	phaseDiscard
	phaseOutput
)

// snapshotCutter is the record walk over the pane's byte stream. A record is handled whole, and one
// too large for the budget is discarded from its header: nothing accumulates beyond a single chunk.
type snapshotCutter struct {
	skipGraphics bool
	graphics     kittyFilter
	budget       int

	phase int
	// Bytes read but not yet handled: the envelope, a record header, or a record being collected.
	buf []byte
	// Payload of a discarded record still to be thrown away.
	discard int
	// How much scrollback has been forwarded.
	spent int
	// Whether any history records were omitted.
	dropped bool
	// How much of the stream went out and how much of it was cut, for the log line.
	kept int
	// The first bytes the stream opened with, kept for the log line: a stream that does not start
	// the way a snapshot does is the first thing to look at when the app shows nothing.
	first []byte
	// The first bytes off the wire, for diagnosing a stream that does not parse.
	raw []byte
	// The records the stream carried, by tag and length, as far as the log line can show them.
	trace                   []string
	key                     uint16
	remaining, pageCount    uint32
	pages                   []byte
	pageLimit, haveManifest bool
}

// apply takes the next bytes of the stream, appends what the app should see to out, and returns it.
func (c *snapshotCutter) apply(out, chunk []byte) []byte {
	if len(c.raw) < 4096 && c.phase == phaseUndecided {
		c.raw = append(c.raw, chunk[:min(4096-len(c.raw), len(chunk))]...)
	}
	if len(c.first) < 16 && len(chunk) > 0 {
		c.first = append(c.first, chunk[:min(16-len(c.first), len(chunk))]...)
	}
	for len(chunk) > 0 {
		switch c.phase {
		case phaseOutput:
			return c.scanOutput(out, chunk)
		case phaseDiscard:
			n := min(c.discard, len(chunk))
			c.discard -= n
			chunk = chunk[n:]
			if c.discard == 0 {
				c.phase = phaseScrollback
			}
		default:
			c.buf = append(c.buf, chunk...)
			chunk = nil
			out = c.records(out)
		}
	}
	return out
}

// records walks what has arrived and forwards the part of it the app should see.
func (c *snapshotCutter) records(out []byte) []byte {
	for {
		if c.phase == phaseOutput {
			data := c.buf
			c.buf = nil
			return c.scanOutput(out, data)
		}
		if c.phase == phaseUndecided {
			if len(c.buf) < envelopeBytes {
				if !couldBeSnapshot(c.buf) {
					c.phase = phaseOutput
					out = append(out, c.buf...)
					c.buf = nil
				}
				return out
			}
			envelope := c.buf[:envelopeBytes]
			c.buf = c.buf[envelopeBytes:]
			if len(c.trace) < 40 {
				c.trace = append(c.trace, fmt.Sprintf("env=%x", envelope))
			}
			if bytes.HasPrefix(envelope, magic) &&
				binary.LittleEndian.Uint16(envelope[len(magic):]) == snapshotVersion {
				c.phase = phaseSnapshot
			} else {
				// Not a snapshot, so these bytes are ordinary output and all of them are the app's.
				c.phase = phaseOutput
			}
			out = append(out, envelope...)
			continue
		}

		if len(c.buf) < headerBytes {
			return out
		}
		tag := binary.LittleEndian.Uint16(c.buf[:2])
		length := int(binary.LittleEndian.Uint32(c.buf[2:6]))
		if len(c.trace) < 40 {
			c.trace = append(c.trace, fmt.Sprintf("%d/%d@%d", tag, length, c.phase))
		}

		if c.phase == phaseScrollback && tag != tagFinish && !(tag == tagHistory && length == 6) &&
			!(c.remaining > 0 && !c.pageLimit && tag == 3 && headerBytes+length <= c.budget-c.spent) {
			if tag == 3 && c.remaining > 0 {
				c.pageLimit = true
				c.remaining--
			}
			c.dropped = true
			if missing := headerBytes + length - len(c.buf); missing > 0 {
				c.buf = nil
				c.discard = missing
				c.phase = phaseDiscard
				return out
			}
			c.buf = c.buf[headerBytes+length:]
			continue
		}
		if len(c.buf) < headerBytes+length {
			return out
		}

		switch {
		case c.phase == phaseScrollback && tag == tagFinish:
			out = c.flushHistory(out)
			out, _ = c.take(out, length)
			c.phase = phaseOutput
		case c.phase == phaseScrollback && tag == tagHistory:
			out = c.flushHistory(out)
			payload := c.buf[headerBytes : headerBytes+length]
			c.key = binary.LittleEndian.Uint16(payload)
			c.remaining = binary.LittleEndian.Uint32(payload[2:])
			c.haveManifest = true
			c.buf = c.buf[headerBytes+length:]
		case c.phase == phaseScrollback:
			end := headerBytes + length
			c.pages = append(c.pages, c.buf[:end]...)
			c.spent += end
			c.remaining--
			c.pageCount++
			c.buf = c.buf[end:]
		case tag == tagReady:
			// The picture ends here and the scrollback begins.
			out, _ = c.take(out, length)
			c.phase = phaseScrollback
		case tag == tagFinish:
			// A blob with no scrollback at all: forward it, and look at what follows.
			out, _ = c.take(out, length)
			c.phase = phaseOutput
		default:
			out, _ = c.take(out, length)
		}
	}
}

// couldBeSnapshot reports whether what has arrived can still be the start of a snapshot: the
// magic, as far as the bytes go.
func couldBeSnapshot(buf []byte) bool {
	n := min(len(buf), len(magic))
	return bytes.Equal(buf[:n], magic[:n])
}

// scanOutput preserves live terminal bytes while looking for another snapshot envelope. Rex may
// resume a channel with additional snapshot blobs after the first FINISH; those must pass through
// the same history budget as the initial snapshot.
func (c *snapshotCutter) scanOutput(out, data []byte) []byte {
	combined := append(c.buf, data...)
	c.buf = nil
	for search := 0; search < len(combined); {
		relative := bytes.Index(combined[search:], magic)
		if relative < 0 {
			break
		}
		start := search + relative
		if len(combined)-start < envelopeBytes {
			out = c.liveOutput(out, combined[:start])
			c.buf = append(c.buf, combined[start:]...)
			return out
		}
		version := binary.LittleEndian.Uint16(combined[start+len(magic) : start+envelopeBytes])
		if version == snapshotVersion {
			out = c.liveOutput(out, combined[:start])
			c.buf = append(c.buf, combined[start:]...)
			c.phase = phaseUndecided
			c.spent = 0
			c.remaining, c.pageCount = 0, 0
			c.pages = c.pages[:0]
			c.pageLimit, c.haveManifest = false, false
			return c.records(out)
		}
		search = start + len(magic)
	}
	keep := 0
	for n := min(len(combined), len(magic)-1); n > 0; n-- {
		if bytes.Equal(combined[len(combined)-n:], magic[:n]) {
			keep = n
			break
		}
	}
	out = c.liveOutput(out, combined[:len(combined)-keep])
	c.buf = append(c.buf, combined[len(combined)-keep:]...)
	return out
}

func (c *snapshotCutter) flushHistory(out []byte) []byte {
	if !c.haveManifest {
		return out
	}
	var manifest [headerBytes + 6]byte
	binary.LittleEndian.PutUint16(manifest[:2], tagHistory)
	binary.LittleEndian.PutUint32(manifest[2:6], 6)
	binary.LittleEndian.PutUint16(manifest[headerBytes:], c.key)
	binary.LittleEndian.PutUint32(manifest[headerBytes+2:], c.pageCount)
	crc := crc32.Update(0, castagnoli, manifest[:6])
	crc = crc32.Update(crc, castagnoli, manifest[headerBytes:])
	binary.LittleEndian.PutUint32(manifest[6:headerBytes], crc)
	out = append(out, manifest[:]...)
	out = append(out, c.pages...)
	c.kept += len(manifest) + len(c.pages)
	c.pages = c.pages[:0]
	c.pageCount, c.remaining = 0, 0
	c.pageLimit, c.haveManifest = false, false
	return out
}

// take forwards one whole record and drops it from the buffer.
func (c *snapshotCutter) take(out []byte, length int) ([]byte, []byte) {
	out = append(out, c.buf[:headerBytes+length]...)
	c.kept += headerBytes + length
	c.buf = c.buf[headerBytes+length:]
	return out, c.buf
}

// log records what this connection carried, so that a cut - or a connection that failed - can be
// seen from the machine that made it instead of inferred from how the app felt.
func (c *snapshotCutter) log(budget, frames, in, out, decoded int, compressed bool, reason error) {
	if dump := os.Getenv("REXCAP_DUMP"); dump != "" && len(c.raw) > 0 {
		_ = os.WriteFile(dump, c.raw, 0o644)
	}
	first := ""
	if len(c.first) > 0 {
		first = hex.EncodeToString(c.first)
	}
	failure := ""
	if reason != nil {
		failure = " reason=" + reason.Error()
	}
	trace := ""
	if len(c.trace) > 0 {
		trace = " records=" + strings.Join(c.trace, ",")
	}
	appendLog(fmt.Sprintf("frames=%d in=%d out=%d phase=%d dropped=%v kept=%d first=%s budget=%d decoded=%d compressed=%t%s%s",
		frames, in, out, c.phase, c.dropped, c.kept, first, budget, decoded, compressed, failure, trace))
}

// appendLog adds one line to the state file, so that what this proxy did - and what a connection
// failed with - can be read from the machine that made it instead of inferred from how the app felt.
func appendLog(line string) {
	path := os.Getenv("REXCAP_LOG")
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return
		}
		path = filepath.Join(home, ".local", "state", "rexcap.log")
	}
	if info, statErr := os.Stat(path); statErr == nil && info.Size() > 1<<20 {
		_ = os.Remove(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer file.Close()
	fmt.Fprintf(file, "%s %s\n", time.Now().Format(time.RFC3339), line)
}

// finishRecord is an empty FINISH: the header alone, with the CRC of the six bytes before it.
func finishRecord() []byte {
	record := make([]byte, headerBytes)
	binary.LittleEndian.PutUint16(record[0:2], tagFinish)
	binary.LittleEndian.PutUint32(record[6:10], crc32.Update(0, castagnoli, record[:6]))
	return record
}
