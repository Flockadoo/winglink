// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !winglink

package dnsfallback

import _ "embed"

// staticDERPMapJSON is Tailscale's relays, the fallback for bootstrap DNS
// before a client has its control server's relay map.
//
//go:embed dns-fallback-servers.json
var staticDERPMapJSON []byte
