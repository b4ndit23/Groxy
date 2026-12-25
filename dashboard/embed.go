package dashboard

import "embed"

// staticFiles holds the dashboard's embedded UI assets. go:embed requires a
// package-level variable, but the FS is only ever read.
//
//go:embed static/*
var staticFiles embed.FS
