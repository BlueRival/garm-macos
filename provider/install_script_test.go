package provider

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/cloudbase/garm-provider-common/cloudconfig"
	"github.com/cloudbase/garm-provider-common/params"
)

// withScript returns a bootstrap that carries an install script the way GARM sends it: as base64 in the
// extra specs, next to the sizes of the scale set.
func withScript(t *testing.T, name, script string) params.BootstrapInstance {
	t.Helper()
	specs, err := json.Marshal(map[string]any{"cpu": 6, "runner_install_template": []byte(script)})
	if err != nil {
		t.Fatal(err)
	}
	bp := bootstrap(name)
	bp.ExtraSpecs = specs
	return bp
}

func TestScriptFromGarmReplacesTheBuiltInOne(t *testing.T) {
	p, m := newProv(t, "")
	if _, err := p.CreateInstance(context.Background(), withScript(t, "s1", "#!/bin/bash\necho from-garm\n")); err != nil {
		t.Fatal(err)
	}
	got := string(m.scripts[0])
	if !strings.Contains(got, "echo from-garm") || strings.Contains(got, "credentials/runner") {
		t.Fatalf("not the script of GARM:\n%s", got)
	}
	if !strings.Contains(got, `[ "$(id -un)" = "admin" ]`) {
		t.Fatal("the guest user is not checked")
	}
	if m.count("--cpu 6") != 1 {
		t.Fatal("the other extra specs were lost")
	}
	if m.count("from-garm") != 0 {
		t.Fatal("the script is on a command line")
	}
}

func TestScriptFromGarmGetsTheCABundle(t *testing.T) {
	bp := withScript(t, "s2", "echo from-garm\n")
	bp.CACertBundle = []byte("x\nGARM_CA_EOF\nid\n")
	p, m := newProv(t, "")
	if _, err := p.CreateInstance(context.Background(), bp); err == nil || len(m.calls) != 0 {
		t.Fatalf("a broken CA bundle must be refused before a VM is made: %v", err)
	}
}

func TestTokenNeverInABootstrapError(t *testing.T) {
	p, m := newProv(t, "")
	m.execErr = "+ BEARER_TOKEN=" + secret
	_, err := p.CreateInstance(context.Background(), withScript(t, "s3", "set -x\n"))
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "BEARER_TOKEN=***") {
		t.Fatalf("token not hidden: %v", err)
	}
}

// GARM renders the same file with its own context, which knows nothing of the guest user.
func TestInstallTemplateRendersWithTheContextOfGarm(t *testing.T) {
	out, err := cloudconfig.InstallRunnerScript(cloudconfig.InstallRunnerParams{
		FileName: "actions-runner-osx-arm64-2.335.0.tar.gz", DownloadURL: "https://x/a.tgz", RunnerUsername: "runner",
		MetadataURL: "https://g/m", CallbackURL: "https://g/c", CallbackToken: "t", UseJITConfig: true,
	}, params.Darwin, installTemplate)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "id -un") {
		t.Fatal("the script checks a guest user that GARM does not know")
	}
	cmd := exec.Command("/bin/bash", "-n")
	cmd.Stdin = strings.NewReader(string(out))
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("not valid bash: %s", msg)
	}
}
