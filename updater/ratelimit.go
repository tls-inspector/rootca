package main

import (
	"context"
	"time"

	"golang.org/x/time/rate"
)

var DomainRateLimits = map[string]*rate.Limiter{}

func init() {
	makeLimiter := func(reqPerWindow int, window time.Duration) *rate.Limiter {
		return rate.NewLimiter(rate.Every(window/time.Duration(reqPerWindow)), reqPerWindow)
	}
	DomainRateLimits["api.github.com"] = makeLimiter(2, time.Second)
	DomainRateLimits["curl.se"] = makeLimiter(2, time.Second)
	DomainRateLimits["ctldl.windowsupdate.com"] = makeLimiter(10, time.Second)
}

func WaitForRateLimit(ctx context.Context, domain string) error {
	limiter, ok := DomainRateLimits[domain]
	if !ok {
		logWarning("No rate limit defined for domain %s", domain)
		return nil
	}
	return limiter.Wait(ctx)
}
