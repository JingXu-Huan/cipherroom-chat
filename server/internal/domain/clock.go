package domain

import "time"

// Clock abstracts system time so 2-minute recall and expiry checks can be deterministically tested.
type Clock interface {
	NowMs() int64
}

type SystemClock struct{}

func (SystemClock) NowMs() int64 {
	return time.Now().UTC().UnixMilli()
}
