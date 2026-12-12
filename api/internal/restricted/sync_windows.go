package restricted

// Directory fsync is unavailable on Windows. The host worker is Linux-only;
// this implementation permits the portable state fixtures to run on Windows.
func syncStateDir(string) error { return nil }
