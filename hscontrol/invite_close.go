package hscontrol

// Close stops the TTL sweeper goroutine that each invitation cache runs; the
// caches stay readable afterwards. Safe to call more than once.
func (f *inviteFlow) Close() {
	f.done.Close()
	f.waiting.Close()
	f.wrongCodes.Close()
}
