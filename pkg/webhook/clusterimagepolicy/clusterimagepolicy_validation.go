// Copyright 2026 The Sigstore Authors.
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

package clusterimagepolicy

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// UnmarshalJSON ensures that policies loaded from the persisted admission
// configuration never carry a non-inlined policy source. The persisted
// representation only understands inline data; a remote or ConfigMap source
// here means that the policy was written by an older or compromised producer
// and its content cannot be trusted to match the ClusterImagePolicy that was
// admitted.
func (a *AttestationPolicy) UnmarshalJSON(data []byte) error {
	type plain AttestationPolicy
	aux := struct {
		*plain
		Remote       json.RawMessage `json:"remote"`
		URL          json.RawMessage `json:"url"`
		ConfigMapRef json.RawMessage `json:"configMapRef"`
	}{
		plain: (*plain)(a),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	for _, field := range []struct {
		name string
		raw  json.RawMessage
	}{
		{name: "remote", raw: aux.Remote},
		{name: "url", raw: aux.URL},
		{name: "configMapRef", raw: aux.ConfigMapRef},
	} {
		if len(bytes.TrimSpace(field.raw)) > 0 && !bytes.Equal(bytes.TrimSpace(field.raw), []byte("null")) {
			return fmt.Errorf("policy.%s is not allowed: policies must be fully inlined before they are persisted", field.name)
		}
	}
	return nil
}

// Validate checks the persisted representation of a ClusterImagePolicy before
// it is handed to the admission webhook. API validation happens when a
// ClusterImagePolicy is created, but the admission webhook consumes a
// ConfigMap that can also contain policies written by an older controller (or
// any other producer with write access). Revalidate here so that an invalid or
// partially migrated policy cannot change admission behaviour after a restart.
func (c *ClusterImagePolicy) Validate() error {
	if c == nil {
		return fmt.Errorf("cluster image policy is nil")
	}
	if len(c.Images) == 0 {
		return fmt.Errorf("images: missing field(s): images")
	}
	for i := range c.Authorities {
		for j := range c.Authorities[i].Attestations {
			if err := c.Authorities[i].Attestations[j].validateAttestationPolicy(); err != nil {
				return fmt.Errorf("authorities[%d].attestations[%d]: %w", i, j, err)
			}
		}
	}
	if c.Policy != nil {
		if err := c.Policy.validateCIPPolicy(); err != nil {
			return fmt.Errorf("policy: %w", err)
		}
	}
	return nil
}

func (p *AttestationPolicy) validateAttestationPolicy() error {
	if p.FetchConfigFile != nil {
		return fmt.Errorf("fetchConfigFile is only allowed on the ClusterImagePolicy level policy")
	}
	if p.IncludeSpec != nil {
		return fmt.Errorf("includeSpec is only allowed on the ClusterImagePolicy level policy")
	}
	if p.IncludeObjectMeta != nil {
		return fmt.Errorf("includeObjectMeta is only allowed on the ClusterImagePolicy level policy")
	}
	if p.IncludeTypeMeta != nil {
		return fmt.Errorf("includeTypeMeta is only allowed on the ClusterImagePolicy level policy")
	}
	// An attestation without a policy is valid; it only verifies that an
	// attestation with the requested predicate type exists.
	if p.Type == "" && p.Data == "" {
		return nil
	}
	if p.Type == "" {
		return fmt.Errorf("type: missing field(s): type")
	}
	return p.validatePolicyData()
}

func (p *AttestationPolicy) validateCIPPolicy() error {
	if p.Type == "" {
		return fmt.Errorf("type: missing field(s): type")
	}
	return p.validatePolicyData()
}

func (p *AttestationPolicy) validatePolicyData() error {
	if p.Type != "cue" && p.Type != "rego" {
		return fmt.Errorf("type: invalid value: %q: only [cue,rego] are supported at the moment", p.Type)
	}
	if p.Data == "" {
		return fmt.Errorf("data: missing field(s): data")
	}
	return nil
}
