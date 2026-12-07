// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build winglink

package main

import (
	"strings"
	"testing"

	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/dnsfallback"
)

// TestWinglinkTaggedBuild runs only in a build with the release tags
// (TestWinglinkReleaseContactsNoTailscale runs it). Winglink talks to our
// control server and relay only: no log upload to log.tailscale.com, no
// network flow logs, no update checks, no captive-portal probes of
// Tailscale's relays, and no bootstrap DNS through Tailscale's relays.
func TestWinglinkTaggedBuild(t *testing.T) {
	for name, on := range map[string]bool{
		"logtail (log upload to log.tailscale.com)":  buildfeatures.HasLogTail,
		"netlog (network flow logs)":                 buildfeatures.HasNetLog,
		"clientupdate (update checks)":               buildfeatures.HasClientUpdate,
		"captiveportal (probes of Tailscale relays)": buildfeatures.HasCaptivePortal,
	} {
		if on {
			t.Errorf("%s is in the Winglink release build", name)
		}
	}
	// No cache: what a client uses before it has our relay map.
	for _, r := range dnsfallback.GetDERPMap().Regions {
		for _, n := range r.Nodes {
			if strings.HasSuffix(n.HostName, "tailscale.com") {
				t.Errorf("the bootstrap DNS fallback asks %s (%s)", n.HostName, n.IPv4)
			}
		}
	}
}
