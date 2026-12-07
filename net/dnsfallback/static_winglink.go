// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build winglink

package dnsfallback

// staticDERPMapJSON is empty in Winglink: bootstrap DNS asks only the relays
// in the map our control server sent (the cache), never Tailscale's.
var staticDERPMapJSON = []byte(`{"Regions":{}}`)
