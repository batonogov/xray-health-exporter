package tunnel

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	clog "github.com/xtls/xray-core/common/log"
)

// xrayLogHandler is the process-wide log handler of the embedded core. The
// core registers a stdout logger of its own on package init and on every
// instance creation. Routing everything through slog keeps stdout for the
// RUN_ONCE metrics and makes core messages follow LOG_FORMAT. XRAY_LOG_LEVEL
// is the threshold.
type xrayLogHandler struct{}

func (xrayLogHandler) Handle(message clog.Message) {
	general, ok := message.(*clog.GeneralMessage)
	if !ok {
		return
	}
	if general.Severity < xrayLogSeverity() {
		return
	}
	var level slog.Level
	switch general.Severity {
	case clog.Severity_Debug:
		level = slog.LevelDebug
	case clog.Severity_Info:
		level = slog.LevelInfo
	case clog.Severity_Warning:
		level = slog.LevelWarn
	default:
		level = slog.LevelError
	}
	text := fmt.Sprint(general.Content)
	// The core announces every instance start at warning level. An exporter with
	// many tunnels would otherwise log a warning per tunnel.
	if general.Severity == clog.Severity_Warning && strings.HasSuffix(text, " started") {
		level = slog.LevelInfo
	}
	slog.Log(context.Background(), level, "xray: "+text)
}

// Severity lets the core skip building messages below the threshold.
func (xrayLogHandler) Severity() clog.Severity {
	return xrayLogSeverity()
}

func xrayLogSeverity() clog.Severity {
	switch strings.ToLower(os.Getenv("XRAY_LOG_LEVEL")) {
	case "debug":
		return clog.Severity_Debug
	case "info":
		return clog.Severity_Info
	case "error":
		return clog.Severity_Error
	case "none":
		return clog.Severity_Error + 1
	default:
		return clog.Severity_Warning
	}
}
