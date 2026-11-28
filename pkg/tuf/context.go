//
// Copyright 2024 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tuf

import (
	"context"
	"time"

	"knative.dev/pkg/controller"
)

type trustrootResyncPeriodKey struct{}

type trustedRootTargetKey struct{}

// DefaultTrustedRootTarget is the TUF target name that holds the JSON
// trusted root when no explicit target name is configured. Both the
// TrustRoot reconciler (which persists trust roots into a ConfigMap) and the
// webhook's runtime TUF consumer default to this target so they always read
// the same trusted root from a repository.
const DefaultTrustedRootTarget = "trusted_root.json"

// ToContext returns a context that includes a key trustrootResyncPeriod
// set to the included duration
func ToContext(ctx context.Context, duration time.Duration) context.Context {
	return context.WithValue(ctx, trustrootResyncPeriodKey{}, duration)
}

// WithTrustedRootTarget returns a context that carries the name of the TUF
// target containing the JSON trusted root. This lets the runtime TUF consumer
// use the same target as a TrustRoot resource configured with a non-default
// trustedRootTarget.
func WithTrustedRootTarget(ctx context.Context, target string) context.Context {
	return context.WithValue(ctx, trustedRootTargetKey{}, target)
}

// TrustedRootTargetFromContext returns the trusted root target name carried
// on the context, or DefaultTrustedRootTarget when none was set.
func TrustedRootTargetFromContext(ctx context.Context) string {
	if target, ok := ctx.Value(trustedRootTargetKey{}).(string); ok && target != "" {
		return target
	}
	return DefaultTrustedRootTarget
}

// FromContextOrDefaults returns a stored trustrootResyncPeriod if attached.
// If not found, it returns a default duration
func FromContextOrDefaults(ctx context.Context) time.Duration {
	x, ok := ctx.Value(trustrootResyncPeriodKey{}).(time.Duration)
	if ok {
		return x
	}
	return controller.DefaultResyncPeriod
}
