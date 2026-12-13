package main

// kittyFilter removes Kitty graphics APCs across WebSocket frames. Other
// terminal strings are passed through without interpreting their contents.
type kittyFilter struct {
	state        byte
	stringEscape bool
	allowBEL     bool
}

func (c *snapshotCutter) liveOutput(out, data []byte) []byte {
	if !c.skipGraphics {
		return append(out, data...)
	}
	return c.graphics.append(out, data)
}

func (f *kittyFilter) append(out, data []byte) []byte {
	const (
		ground = iota
		escape
		apc
		graphics
		otherString
	)
	for _, b := range data {
		switch f.state {
		case ground:
			if b == 0x1b {
				f.state = escape
			} else {
				out = append(out, b)
			}
		case escape:
			if b == '_' {
				f.state = apc
				continue
			}
			out = append(out, 0x1b)
			if b == 0x1b {
				continue
			}
			out = append(out, b)
			f.state = ground
			if b == ']' || b == 'P' || b == '^' || b == 'X' {
				f.state = otherString
				f.allowBEL = b == ']'
			}
		case apc:
			if b == 'G' {
				f.state = graphics
			} else {
				out = append(out, 0x1b, '_', b)
				f.state = otherString
				f.allowBEL = false
				f.stringEscape = b == 0x1b
			}
		case graphics, otherString:
			if f.state == otherString {
				out = append(out, b)
			}
			if (f.stringEscape && b == 0x5c) || (f.state == otherString && f.allowBEL && b == 7) || b == 0x18 || b == 0x1a {
				f.state = ground
			}
			f.stringEscape = b == 0x1b
		}
	}
	return out
}
