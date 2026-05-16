// Package cel compiles and evaluates Vouch's policy bundles. A bundle is a
// list of rules per phase; each rule's `when` expression is a CEL boolean,
// `reason` / `ttl` / `required.<cap>` are also CEL expressions. The first
// rule whose `when` is true in a given phase wins.
package cel

import (
	celgo "github.com/google/cel-go/cel"
)

// activationKeys are the variables exposed to bundle expressions. Keep this
// list and the package-level documentation in sync.
const (
	varRequest        = "request"
	varHasPublishedAt = "has_published_at"
	varPublishedAt    = "published_at"
	varNow            = "now"
	varRequired       = "required"
	varVerification   = "verification"
	varCacheOutcome   = "cache_outcome"
	varBestTrustLevel = "best_trust_level"
	varSupportsProv   = "ecosystem_supports_provenance"
	varConfig         = "config"
)

// env returns the CEL environment that all rules in a bundle compile
// against. The variable schema is fixed; changing it is a breaking change
// for operator-authored bundles.
func env() (*celgo.Env, error) {
	return celgo.NewEnv(
		celgo.Variable(varRequest, celgo.MapType(celgo.StringType, celgo.StringType)),
		celgo.Variable(varHasPublishedAt, celgo.BoolType),
		celgo.Variable(varPublishedAt, celgo.TimestampType),
		celgo.Variable(varNow, celgo.TimestampType),
		celgo.Variable(varRequired, celgo.MapType(celgo.StringType, celgo.BoolType)),
		celgo.Variable(varVerification, celgo.MapType(celgo.StringType, celgo.DynType)),
		celgo.Variable(varCacheOutcome, celgo.StringType),
		celgo.Variable(varBestTrustLevel, celgo.IntType),
		celgo.Variable(varSupportsProv, celgo.BoolType),
		celgo.Variable(varConfig, celgo.MapType(celgo.StringType, celgo.DynType)),
	)
}
