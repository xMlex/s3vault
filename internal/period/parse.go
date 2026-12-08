package period

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Parse accepts Go durations plus day and week suffixes: 7d, 24h, 30d, 1w.
//
// A negative or overflowing duration is rejected: `--older-than` is a cutoff
// subtracted from now, so a negative value selects every file (including ones
// being written) and an overflow wraps into a negative one. Both turn an
// archive run with --delete-after-upload into deletion of live data.
func Parse(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if d, err := time.ParseDuration(s); err == nil {
		return checkedDuration(d, s)
	}

	i := 0
	for i < len(s) && (unicode.IsDigit(rune(s[i])) || s[i] == '.') {
		i++
	}
	if i == 0 || i == len(s) {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	n, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", s, err)
	}
	if n < 0 {
		return 0, fmt.Errorf("negative duration %q", s)
	}

	unit, ok := suffixUnit(s[i:])
	if !ok {
		return 0, fmt.Errorf("invalid duration %q", s)
	}

	// time.Duration is int64 nanoseconds; converting an out-of-range float
	// silently wraps (often to a negative value). Compare the product, not a
	// quotient: at the boundary the quotient check lets 2^63 through and the
	// conversion yields MinInt64.
	d := n * float64(unit)
	if d >= float64(math.MaxInt64) {
		return 0, fmt.Errorf("duration %q overflows time.Duration", s)
	}

	return time.Duration(d), nil
}

func checkedDuration(d time.Duration, s string) (time.Duration, error) {
	if d < 0 {
		return 0, fmt.Errorf("negative duration %q", s)
	}

	return d, nil
}

func suffixUnit(suffix string) (time.Duration, bool) {
	switch strings.ToLower(suffix) {
	case "d", "day", "days":
		return 24 * time.Hour, true
	case "w", "week", "weeks":
		return 7 * 24 * time.Hour, true
	default:
		return 0, false
	}
}
