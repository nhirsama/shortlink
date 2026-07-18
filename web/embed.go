package web

import "embed"

// Files contains the templates and static assets served by the Go process.
//
//go:embed templates/*.html static/*
var Files embed.FS
