package web

import "embed"

// StaticFiles holds the embedded frontend assets so x-vault deploys as a single binary.
//
//go:embed static/*
var StaticFiles embed.FS
