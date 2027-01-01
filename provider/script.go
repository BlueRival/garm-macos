package provider

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/cloudbase/garm-provider-common/cloudconfig"
	"github.com/cloudbase/garm-provider-common/params"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/safe"
)

// installTemplate is the built-in install script. It is a file because GARM can use it too, as the template
// of a darwin scale set or pool. Every value has passed internal/safe before it is rendered here, so the
// double-quoted shell strings in it cannot be broken out of. The whole body is a function called with
// </dev/null, so no command can swallow the rest of the script from stdin.
//
//go:embed runner_install.tmpl
var installTemplate string

// prelude is what the provider itself adds in front of every install script, its own or the one of GARM:
// the guest user must be the configured one, and the guest must trust the CA bundle before it calls GARM.
func prelude(guestUser string, bundle []byte) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, `#!/bin/bash
[ "$(id -un)" = "%[1]s" ] || { echo "guest agent runs as another user than guest_user %[1]s" >&2; exit 1; }
`, guestUser)
	if len(bundle) == 0 {
		return b.Bytes(), nil
	}
	ca, err := canonicalCA(bundle)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(&b, `CA_FILE="$(mktemp -t garm-ca)" && cat > "$CA_FILE" <<'GARM_CA_EOF'
%s
GARM_CA_EOF
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$CA_FILE" || { echo "failed to trust CA bundle" >&2; exit 1; }
rm -f "$CA_FILE"
`, ca)
	return b.Bytes(), nil
}

// BootstrapScript returns what runs in the guest: the prelude, then the script GARM sent, or the built-in
// one when GARM sent none.
func BootstrapScript(bp params.BootstrapInstance, spec Spec, guestUser string) ([]byte, error) {
	if len(spec.RunnerInstallTemplate) == 0 {
		return RenderBootstrap(bp, guestUser)
	}
	pre, err := prelude(guestUser, bp.CACertBundle)
	if err != nil {
		return nil, err
	}
	return append(pre, spec.RunnerInstallTemplate...), nil
}

// SelectTools returns the macOS arm64 runner download from the tool list.
func SelectTools(tools []params.RunnerApplicationDownload) (params.RunnerApplicationDownload, error) {
	for _, t := range tools {
		if t.GetOS() == "osx" && t.GetArchitecture() == "arm64" {
			return t, nil
		}
	}
	return params.RunnerApplicationDownload{}, fmt.Errorf("no osx/arm64 runner download in the tools list")
}

// canonicalCA parses a PEM bundle and returns it re-encoded, so nothing but
// base64 and fixed header lines can reach the heredoc.
func canonicalCA(bundle []byte) (string, error) {
	var out bytes.Buffer
	rest := bundle
	n := 0
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return "", fmt.Errorf("CA bundle: unexpected PEM block %q", blk.Type)
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return "", fmt.Errorf("CA bundle: %w", err)
		}
		// EncodeToMemory cannot fail for a header-less block; there is no
		// error path to guard.
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes}))
		n++
	}
	if n == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", fmt.Errorf("CA bundle: not a clean PEM certificate bundle")
	}
	return strings.TrimRight(out.String(), "\n"), nil
}

// RenderBootstrap validates every field of the (untrusted) bootstrap
// parameters and renders the guest script.
func RenderBootstrap(bp params.BootstrapInstance, guestUser string) ([]byte, error) {
	tool, err := SelectTools(bp.Tools)
	if err != nil {
		return nil, err
	}
	if err := safe.VMName(bp.Name); err != nil {
		return nil, err
	}
	if err := safe.HTTPURL("download url", tool.GetDownloadURL()); err != nil {
		return nil, err
	}
	if err := safe.FileName(tool.GetFilename()); err != nil {
		return nil, err
	}
	if t := tool.GetTempDownloadToken(); t != "" {
		if err := safe.Token(t); err != nil {
			return nil, err
		}
	}
	extra := map[string]string{}
	if s := tool.GetSHA256Checksum(); s != "" {
		if err := safe.SHA256(s); err != nil {
			return nil, err
		}
		extra["sha256"] = strings.ToLower(s)
	}
	if err := safe.HTTPURL("metadata url", bp.MetadataURL); err != nil {
		return nil, err
	}
	if err := safe.HTTPURL("callback url", bp.CallbackURL); err != nil {
		return nil, err
	}
	if err := safe.Token(bp.InstanceToken); err != nil {
		return nil, fmt.Errorf("instance token: %w", err)
	}
	if !bp.JitConfigEnabled {
		if err := safe.HTTPURL("repo url", bp.RepoURL); err != nil {
			return nil, err
		}
	}
	if bp.GitHubRunnerGroup != "" {
		if err := safe.Label(bp.GitHubRunnerGroup); err != nil {
			return nil, err
		}
	}
	if len(bp.Labels) > 64 {
		return nil, fmt.Errorf("too many labels")
	}
	for _, l := range bp.Labels {
		if err := safe.Label(l); err != nil {
			return nil, err
		}
	}
	pre, err := prelude(guestUser, bp.CACertBundle)
	if err != nil {
		return nil, err
	}
	ip := cloudconfig.InstallRunnerParams{
		FileName:          tool.GetFilename(),
		DownloadURL:       tool.GetDownloadURL(),
		TempDownloadToken: tool.GetTempDownloadToken(),
		MetadataURL:       bp.MetadataURL,
		RunnerUsername:    guestUser,
		RunnerGroup:       "staff",
		RepoURL:           bp.RepoURL,
		RunnerName:        bp.Name,
		RunnerLabels:      strings.Join(bp.Labels, ","),
		CallbackURL:       bp.CallbackURL,
		CallbackToken:     bp.InstanceToken,
		GitHubRunnerGroup: bp.GitHubRunnerGroup,
		ExtraContext:      extra,
		UseJITConfig:      bp.JitConfigEnabled,
		// EnableBootDebug is deliberately not forwarded: bash -x would echo
		// the tokens into the stderr we may log.
	}
	script, err := cloudconfig.InstallRunnerScript(ip, params.Darwin, installTemplate)
	if err != nil {
		return nil, err
	}
	return append(pre, script...), nil
}
