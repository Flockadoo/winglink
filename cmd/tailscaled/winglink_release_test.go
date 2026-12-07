// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"tailscale.com/tstest/deptest"
)

// winglinkReleaseTags returns the build tags the release workflow
// (.github/workflows/binary.yml) builds Winglink with.
func winglinkReleaseTags(t *testing.T) string {
	b, err := os.ReadFile("../../winglink.tags")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// Flockadoo never turns on Tailscale SSH, Serve or the web client, so the
// release build leaves their code out of the root daemon entirely
// (TS-2026-014 to 017 were all in that code).
func TestWinglinkReleaseOmitsSSHServeAndWebClient(t *testing.T) {
	tags := winglinkReleaseTags(t)
	if !strings.Contains(","+tags+",", ",ts_include_cli,") {
		t.Fatalf("release tags %q must keep the CLI (ts_include_cli)", tags)
	}

	const msg = "the Winglink release build must not include it"
	for _, goos := range []string{"linux", "darwin", "windows"} {
		deptest.DepChecker{
			GOOS:   goos,
			GOARCH: "amd64",
			Tags:   tags,
			BadDeps: map[string]string{
				"tailscale.com/ssh/tailssh": msg,
				"tempfork/gliderlabs/ssh":   msg,
				"github.com/pkg/sftp":       msg,
				"tailscale.com/client/web":  msg,
			},
		}.Check(t)
	}

	// go list does not compile; a tag set can list cleanly and still fail
	// to build (ts_omit_serve without ts_omit_acme does).
	if out, err := exec.Command("go", "build", "-tags", tags, "-o", t.TempDir()+"/winglink", ".").CombinedOutput(); err != nil {
		t.Fatalf("release tags %q do not build: %v\n%s", tags, err, out)
	}

	// Serve has no package of its own; its code is files in ipnlocal.
	out, err := exec.Command("go", "list", "-tags", tags, "-f", `{{join .GoFiles " "}}`, "tailscale.com/ipn/ipnlocal").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for f := range strings.FieldsSeq(string(out)) {
		if f == "serve.go" {
			t.Errorf("ipn/ipnlocal/serve.go is in the release build (tags %q)", tags)
		}
	}
}

// Winglink never talks to Tailscale's servers (2026-12-07: a client held an
// open connection to log.tailscale.com, and asked Tailscale's relays to
// resolve our control server when DNS failed). The release tags leave that
// code out, and a test built with exactly those tags checks it.
func TestWinglinkReleaseContactsNoTailscale(t *testing.T) {
	tags := winglinkReleaseTags(t)
	for _, want := range []string{"winglink", "ts_omit_logtail", "ts_omit_netlog", "ts_omit_clientupdate", "ts_omit_captiveportal"} {
		if !strings.Contains(","+tags+",", ","+want+",") {
			t.Errorf("release tags %q lack %s", tags, want)
		}
	}
	// -v: without the winglink tag the file is not compiled and "ok" means nothing ran.
	out, err := exec.Command("go", "test", "-v", "-count=1", "-tags", tags, "-run", "^TestWinglinkTaggedBuild$", ".").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestWinglinkTaggedBuild") {
		t.Fatalf("the tagged build check failed: %v\n%s", err, out)
	}
}
