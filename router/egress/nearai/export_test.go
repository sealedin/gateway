package nearai

import "time"

// SetClock pins the attester's clock.
func SetClock(a *Attester, now func() time.Time) { a.now = now }
