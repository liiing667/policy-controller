//
// Copyright 2021 The Sigstore Authors.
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

package webhook

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"knative.dev/pkg/logging"

	"github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/cosign/v3/pkg/oci"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
	"github.com/sigstore/policy-controller/pkg/apis/policy/v1alpha1"
	policycontrollerconfig "github.com/sigstore/policy-controller/pkg/config"
	webhookcip "github.com/sigstore/policy-controller/pkg/webhook/clusterimagepolicy"
	"github.com/sigstore/sigstore/pkg/signature"
)

func valid(ctx context.Context, ref name.Reference, keys []crypto.PublicKey, hashAlgo crypto.Hash, checkOpts *cosign.CheckOpts) ([]oci.Signature, error) {
	if len(keys) == 0 {
		return validSignatures(ctx, ref, checkOpts)
	}
	// We return nil if ANY key matches
	var lastErr error
	for _, k := range keys {
		verifier, err := signature.LoadVerifier(k, hashAlgo)
		if err != nil {
			logging.FromContext(ctx).Errorf("error creating verifier: %v", err)
			lastErr = err
			continue
		}
		checkOpts.SigVerifier = verifier
		sps, err := validSignatures(ctx, ref, checkOpts)
		if err != nil {
			logging.FromContext(ctx).Errorf("error validating signatures: %v", err)
			lastErr = err
			continue
		}
		return sps, nil
	}
	logging.FromContext(ctx).Debug("No valid signatures were found.")
	return nil, lastErr
}

// For testing
var cosignVerifySignatures = cosign.VerifyImageSignatures
var cosignVerifyAttestations = cosign.VerifyImageAttestations
var ociremoteResolveDigest = ociremote.ResolveDigest
var ociremoteReferrers = ociremote.Referrers
var ociremoteSignedImage = ociremote.SignedImage
var testProcessAttestationArtifact = processAttestationArtifact

func validSignatures(ctx context.Context, ref name.Reference, checkOpts *cosign.CheckOpts) ([]oci.Signature, error) {
	checkOpts.ClaimVerifier = cosign.SimpleClaimVerifier
	sigs, _, err := cosignVerifySignatures(ctx, ref, checkOpts)
	return sigs, err
}

func validAttestations(ctx context.Context, ref name.Reference, checkOpts *cosign.CheckOpts, policyOptions ...any) ([]oci.Signature, error) {
	cfg := policycontrollerconfig.FromContextOrDefaults(ctx)
	if cfg.EnableOCI11 {
		if attestations, err := discoverAttestationsOCI11(ctx, ref, checkOpts, policyOptions...); err == nil {
			return attestations, nil
		}
	}

	checkOpts.ClaimVerifier = cosign.IntotoSubjectClaimVerifier
	attestations, _, err := cosignVerifyAttestations(ctx, ref, checkOpts)
	return attestations, err
}

// attestationPolicy captures the parts of an authority that determine where
// its attestations live and which attestations are relevant to it. OCI 1.1
// referrer discovery happens before the authority's predicate policies are
// evaluated, so discovery has to be told about them explicitly.
type attestationPolicy struct {
	repository     *name.Repository
	predicateTypes map[string]struct{}
}

func newAttestationPolicy(ctx context.Context, authority webhookcip.Authority) attestationPolicy {
	ret := attestationPolicy{
		repository:     sourceRepository(ctx, authority),
		predicateTypes: predicateTypes(authority.Attestations),
	}
	return ret
}

func (p *attestationPolicy) addRepository(repository *name.Repository) {
	if repository != nil && repository.Name() != "" {
		p.repository = repository
	}
}

func (p *attestationPolicy) addPredicateTypes(types ...string) {
	for _, predicateType := range types {
		if predicateType == "" {
			continue
		}
		if p.predicateTypes == nil {
			p.predicateTypes = map[string]struct{}{}
		}
		p.predicateTypes[canonicalPredicateType(predicateType)] = struct{}{}
	}
}

func (p *attestationPolicy) addAttestationPolicies(attestations []webhookcip.AttestationPolicy) {
	for _, attestation := range attestations {
		p.addPredicateTypes(attestation.PredicateType)
	}
}

func (p *attestationPolicy) addV1Alpha1Attestations(attestations []v1alpha1.Attestation) {
	for _, attestation := range attestations {
		p.addPredicateTypes(attestation.PredicateType)
	}
}

func (p attestationPolicy) matchesPredicateType(predicateType string) bool {
	if len(p.predicateTypes) == 0 {
		return true
	}
	_, ok := p.predicateTypes[canonicalPredicateType(predicateType)]
	return ok
}

func canonicalPredicateType(predicateType string) string {
	if canonical, ok := options.PredicateTypeMap[predicateType]; ok {
		return canonical
	}
	return predicateType
}

func predicateTypes(attestations []webhookcip.AttestationPolicy) map[string]struct{} {
	var ret map[string]struct{}
	for _, attestation := range attestations {
		if attestation.PredicateType == "" {
			continue
		}
		if ret == nil {
			ret = map[string]struct{}{}
		}
		ret[canonicalPredicateType(attestation.PredicateType)] = struct{}{}
	}
	return ret
}

// attestationPolicyFromArgs interprets the optional policy inputs accepted by
// validAttestations/discoverAttestationsOCI11. Keeping this variadic preserves
// the existing callers (and the direct-discovery tests), while letting the
// authority-aware path carry the persisted source and predicate configuration
// into discovery.
func attestationPolicyFromArgs(ctx context.Context, args ...any) attestationPolicy {
	var ret attestationPolicy
	for _, arg := range args {
		switch value := arg.(type) {
		case attestationPolicy:
			if value.repository != nil {
				ret.addRepository(value.repository)
			}
			for predicateType := range value.predicateTypes {
				ret.addPredicateTypes(predicateType)
			}
		case *attestationPolicy:
			if value != nil {
				if value.repository != nil {
					ret.addRepository(value.repository)
				}
				for predicateType := range value.predicateTypes {
					ret.addPredicateTypes(predicateType)
				}
			}
		case webhookcip.Authority:
			ret.addRepository(sourceRepository(ctx, value))
			ret.addAttestationPolicies(value.Attestations)
		case *webhookcip.Authority:
			if value != nil {
				ret.addRepository(sourceRepository(ctx, *value))
				ret.addAttestationPolicies(value.Attestations)
			}
		case []v1alpha1.Source:
			ret.addRepository(sourceRepositoryFromSources(ctx, value))
		case v1alpha1.Source:
			ret.addRepository(sourceRepositoryFromSources(ctx, []v1alpha1.Source{value}))
		case []webhookcip.AttestationPolicy:
			ret.addAttestationPolicies(value)
		case webhookcip.AttestationPolicy:
			ret.addAttestationPolicies([]webhookcip.AttestationPolicy{value})
		case []v1alpha1.Attestation:
			ret.addV1Alpha1Attestations(value)
		case v1alpha1.Attestation:
			ret.addV1Alpha1Attestations([]v1alpha1.Attestation{value})
		case name.Repository:
			repository := value
			ret.addRepository(&repository)
		case *name.Repository:
			ret.addRepository(value)
		case name.Digest:
			repository := value.Repository
			ret.addRepository(&repository)
		case []string:
			ret.addPredicateTypes(value...)
		case string:
			ret.addPredicateTypes(value)
		case map[string]struct{}:
			for predicateType := range value {
				ret.addPredicateTypes(predicateType)
			}
		}
	}
	return ret
}

func discoverAttestationsOCI11(ctx context.Context, ref name.Reference, checkOpts *cosign.CheckOpts, policyOptions ...any) ([]oci.Signature, error) {
	digest, err := ociremoteResolveDigest(ref, checkOpts.RegistryClientOpts...)
	if err != nil {
		return nil, err
	}

	attestationPolicyOptions := attestationPolicyFromArgs(ctx, policyOptions...)
	// The referrers API is rooted at a repository. Use the repository from the
	// authority's source (when configured) so a policy that remaps signatures
	// and attestations to another repository does not accidentally discover
	// referrers from the image repository instead.
	repository := digest.Repository
	if attestationPolicyOptions.repository != nil {
		repository = *attestationPolicyOptions.repository
	}
	referrersDigest := repository.Digest(digest.DigestStr())

	indexManifest, err := ociremoteReferrers(referrersDigest, "", checkOpts.RegistryClientOpts...)
	if err != nil {
		return nil, err
	}

	var allSigs []oci.Signature
	for _, manifest := range indexManifest.Manifests {
		if strings.Contains(manifest.ArtifactType, "in-toto") {
			sigs, err := testProcessAttestationArtifact(manifest, repository, checkOpts.RegistryClientOpts)
			if err != nil {
				logging.FromContext(ctx).Debugf("Failed to process attestation artifact: %v", err)
				continue
			}
			allSigs = append(allSigs, sigs...)
		}
	}

	if len(allSigs) == 0 {
		return nil, fmt.Errorf("no attestations found")
	}

	// Referrers include every in-toto artifact attached to the image. Only
	// retain the ones whose predicate type is requested by this authority, so
	// unrelated referrers cannot satisfy (or suppress the legacy fallback for)
	// the policy currently being evaluated.
	if len(attestationPolicyOptions.predicateTypes) > 0 {
		filtered := make([]oci.Signature, 0, len(allSigs))
		for _, sig := range allSigs {
			predicateType, err := signaturePredicateType(sig)
			if err != nil {
				// Be permissive for payloads we cannot classify. The
				// authority-level predicate evaluation below will still
				// reject them if they do not match.
				filtered = append(filtered, sig)
				continue
			}
			if attestationPolicyOptions.matchesPredicateType(predicateType) {
				filtered = append(filtered, sig)
			}
		}
		if len(filtered) == 0 {
			return nil, fmt.Errorf("no attestations found matching predicate types")
		}
		allSigs = filtered
	}

	return allSigs, nil
}

func signaturePredicateType(sig oci.Signature) (string, error) {
	payload, err := sig.Payload()
	if err != nil {
		return "", err
	}

	var envelope struct {
		Payload string `json:"payload"`
	}
	decoded := payload
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return "", err
	}
	if envelope.Payload != "" {
		decoded, err = base64.StdEncoding.DecodeString(envelope.Payload)
		if err != nil {
			return "", err
		}
	}

	var statement struct {
		PredicateType string `json:"predicateType"`
	}
	if err := json.Unmarshal(decoded, &statement); err != nil {
		return "", err
	}
	if statement.PredicateType == "" {
		return "", fmt.Errorf("attestation statement has no predicate type")
	}
	return statement.PredicateType, nil
}

func processAttestationArtifact(result v1.Descriptor, repository name.Repository, registryOpts []ociremote.Option) ([]oci.Signature, error) {
	// Validate the digest, but derive the ref from the repository so the
	// registry (including its HTTP/HTTPS scheme) is preserved.
	if _, err := name.NewDigest(fmt.Sprintf("%s@%s", repository, result.Digest.String())); err != nil {
		return nil, err
	}
	attRef := repository.Digest(result.Digest.String())

	signedEntity, err := ociremoteSignedImage(attRef, registryOpts...)
	if err != nil {
		return nil, err
	}

	layers, err := signedEntity.Layers()
	if err != nil || len(layers) == 0 {
		return nil, fmt.Errorf("no layers found")
	}

	rc, err := layers[0].Uncompressed()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	dsseEnvelope, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}

	var envelope struct {
		Payload    string `json:"payload"`
		Signatures []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}

	if err := json.Unmarshal(dsseEnvelope, &envelope); err != nil {
		return nil, err
	}

	var signatures []oci.Signature
	for _, sig := range envelope.Signatures {
		payloadStruct := map[string]interface{}{
			"payload": envelope.Payload,
		}
		payloadBytes, _ := json.Marshal(payloadStruct)
		if ociSig, err := static.NewSignature(payloadBytes, sig.Sig); err == nil {
			signatures = append(signatures, ociSig)
		}
	}

	return signatures, nil
}

func parsePems(b []byte) []*pem.Block {
	p, rest := pem.Decode(b)
	if p == nil {
		return nil
	}
	pems := []*pem.Block{p}

	if rest != nil {
		return append(pems, parsePems(rest)...)
	}
	return pems
}
