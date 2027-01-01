//go:build unix

package host

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runWrapper runs the wrapper with stubs for tart, launchctl and date, and
// returns its exit status and the commands in the order in which they ran.
// The body of the tart stub can use $n, the number of the start; the clock of
// the date stub is the file named $clock, in seconds.
func runWrapper(t *testing.T, tart string) (int, string) {
	t.Helper()
	dir := t.TempDir()
	trace, clock, count := filepath.Join(dir, "trace"), filepath.Join(dir, "clock"), filepath.Join(dir, "count")
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("clock", "100")
	write("count", "0")
	write("date", "#!/bin/sh\ncat '"+clock+"'\n")
	tartStub := write("tart", "#!/bin/sh\necho \"tart $*\" >> '"+trace+"'\nclock='"+clock+"'\n"+
		"read -r n < '"+count+"'; n=$((n + 1)); echo $n > '"+count+"'\n"+tart+"\n")
	lctl := write("launchctl", "#!/bin/sh\necho \"launchctl $*\" >> '"+trace+"'\n")
	cmd := exec.Command("/bin/sh", write("run-vm.sh", WrapperScript), "garm.tart.vm", lctl, tartStub, "vm")
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	err := cmd.Run()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	b, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(b)
}

const (
	wrapperRun    = "tart run --no-graphics vm\n"
	wrapperRemove = "launchctl remove garm.tart.vm\n"
)

// The wrapper runs tart, then removes its own launchd label (so a graceful
// `tart stop` is not followed by a KeepAlive relaunch), and returns tart's
// exit status.
func TestWrapper(t *testing.T) {
	for name, c := range map[string]struct {
		tart   string
		starts int
		code   int
	}{
		"a VM that is shut down":                   {"exit 0", 1, 0},
		"a VM that ran and then failed":            {"echo 160 > $clock; exit 1", 1, 1},
		"a start ended by a signal":                {"exit 143", 1, 143},
		"another status than a failed start":       {"exit 3", 1, 3},
		"a disk in use at the first two starts":    {"[ $n -gt 2 ] || exit 1", 3, 0},
		"a start that fails every time":            {"exit 1", 10, 1},
		"a failed start, then a VM that ran a day": {"[ $n -gt 1 ] || exit 1; echo 86500 > $clock; exit 1", 2, 1},
	} {
		t.Run(name, func(t *testing.T) {
			code, trace := runWrapper(t, c.tart)
			if want := strings.Repeat(wrapperRun, c.starts) + wrapperRemove; code != c.code || trace != want {
				t.Fatalf("status %d and trace %q, want %d and %q", code, trace, c.code, want)
			}
		})
	}
}
