package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	colorDim   = "\033[2m"
	colorReset = "\033[0m"
	colorDebug = "\033[90m"
	colorError = "\033[31m"
	colorInfo  = "\033[32m"
	colorWarn  = "\033[33m"
)

type colorHandler struct {
	out    io.Writer
	level  slog.Leveler
	mu     *sync.Mutex
	attrs  []slog.Attr
	groups []string
	color  bool
}

func newColorHandler(out io.Writer, level slog.Leveler) *colorHandler {
	if level == nil {
		level = slog.LevelInfo
	}
	return &colorHandler{out: out, level: level, mu: &sync.Mutex{}, color: os.Getenv("NO_COLOR") == ""}
}

func NewLogger(out io.Writer, level slog.Leveler) *slog.Logger {
	return slog.New(newColorHandler(out, level))
}

func fatal(log *slog.Logger, msg string, args ...any) {
	log.Error(msg, args...)
	os.Exit(1)
}

func (h *colorHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

func (h *colorHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	msgColor := messageColor(r.Message, r.Level)
	b.WriteString(h.paint(colorDim, r.Time.Format(time.DateTime)))
	b.WriteByte(' ')
	b.WriteString(h.paint(levelColor(r.Level), levelName(r.Level)))
	if r.Message != "" {
		b.WriteByte(' ')
		b.WriteString(h.paint(msgColor, r.Message))
	}

	h.writeAttrs(&b, h.attrs, msgColor)
	r.Attrs(func(a slog.Attr) bool {
		h.writeAttr(&b, a, msgColor)
		return true
	})
	b.WriteByte('\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.out, b.String())
	return err
}

func (h *colorHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.attrs = append(append([]slog.Attr{}, h.attrs...), attrs...)
	return &clone
}

func (h *colorHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	clone := *h
	clone.groups = append(append([]string{}, h.groups...), name)
	return &clone
}

func (h *colorHandler) writeAttrs(b *strings.Builder, attrs []slog.Attr, valueColor string) {
	for _, attr := range attrs {
		h.writeAttr(b, attr, valueColor)
	}
}

func (h *colorHandler) writeAttr(b *strings.Builder, attr slog.Attr, valueColor string) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}
	if attr.Value.Kind() == slog.KindGroup {
		for _, child := range attr.Value.Group() {
			child.Key = attr.Key + "." + child.Key
			h.writeAttr(b, child, valueColor)
		}
		return
	}
	key := attr.Key
	if len(h.groups) > 0 {
		key = strings.Join(append(append([]string{}, h.groups...), key), ".")
	}
	b.WriteByte(' ')
	b.WriteString(h.paint(colorDebug, key))
	b.WriteByte('=')
	b.WriteString(h.paint(valueColor, formatLogValue(attr.Value)))
}

func (h *colorHandler) paint(color, value string) string {
	if !h.color {
		return value
	}
	return color + value + colorReset
}

func levelName(level slog.Level) string {
	switch {
	case level < slog.LevelInfo:
		return "DEBUG"
	case level < slog.LevelWarn:
		return "INFO "
	case level < slog.LevelError:
		return "WARN "
	default:
		return "ERROR"
	}
}

func levelColor(level slog.Level) string {
	switch {
	case level < slog.LevelInfo:
		return colorDebug
	case level < slog.LevelWarn:
		return colorInfo
	case level < slog.LevelError:
		return colorWarn
	default:
		return colorError
	}
}

func messageColor(message string, level slog.Level) string {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "disconnect"):
		return colorError
	case strings.Contains(lower, "switch"):
		return colorInfo
	case strings.Contains(lower, "connect") || strings.Contains(lower, "recover"):
		return colorInfo
	default:
		return levelColor(level)
	}
}

func formatLogValue(v slog.Value) string {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return strconv.Quote(v.String())
	case slog.KindTime:
		return strconv.Quote(v.Time().Format(time.RFC3339Nano))
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindAny:
		return fmt.Sprint(v.Any())
	default:
		return v.String()
	}
}
