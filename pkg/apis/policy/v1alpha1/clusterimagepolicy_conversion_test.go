// Copyright 2022 The Sigstore Authors.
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

package v1alpha1

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"knative.dev/pkg/ptr"

	"github.com/sigstore/policy-controller/pkg/apis/policy/v1beta1"
)

// Test v1alpha1 -> v1beta1 -> v1alpha1
func TestConversionRoundTripV1alpha1(t *testing.T) {
	tests := []struct {
		name string
		in   *ClusterImagePolicy
	}{{name: "key and keyless",
		in: &ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: ClusterImagePolicySpec{
				Images: []ImagePattern{{Glob: "*"}},
				Authorities: []Authority{
					{Key: &KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Keyless: &KeylessRef{
						Identities: []Identity{{Subject: "subject", Issuer: "issuer"}},
						CACert:     &KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					}},
				},
			},
		},
	}, {name: "key, keyless, and static, regexp",
		in: &ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: ClusterImagePolicySpec{
				Images: []ImagePattern{{Glob: "*"}},
				Authorities: []Authority{
					{Key: &KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Keyless: &KeylessRef{
						Identities: []Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:     &KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					}},
					{Static: &StaticRef{Action: "pass"}},
				},
			},
		},
	}, {name: "key and keyless, regexp",
		in: &ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: ClusterImagePolicySpec{
				Images: []ImagePattern{{Glob: "*"}},
				Authorities: []Authority{
					{Key: &KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Keyless: &KeylessRef{
						Identities: []Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:     &KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					}},
				},
			},
		},
	}, {name: "source and attestations",
		in: &ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: ClusterImagePolicySpec{
				Mode:   "warn",
				Images: []ImagePattern{{Glob: "*"}},
				Authorities: []Authority{
					{Key: &KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Sources: []Source{{
						OCI:                  "registry.example.com",
						TagPrefix:            ptr.String("sbom"),
						SignaturePullSecrets: []v1.LocalObjectReference{{Name: "sps-secret"}}}}},
					{Attestations: []Attestation{{
						Name:          "attestation-0",
						PredicateType: "vuln",
						Policy: &Policy{
							Type: "cue",
							Data: "cue language goes here",
						},
					}}},
				},
			},
		},
	}, {name: "match resources and top-level policy are preserved",
		in: &ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: ClusterImagePolicySpec{
				Images: []ImagePattern{{Glob: "*"}},
				Authorities: []Authority{
					{Static: &StaticRef{Action: "pass"}},
				},
				Policy: &Policy{
					Type: "cue",
					Data: "cue language goes here",
				},
				Match: []MatchResource{{
					GroupVersionResource: metav1.GroupVersionResource{
						Group:    "apps",
						Version:  "v1",
						Resource: "deployments",
					},
					ResourceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"app": "demo"},
					},
				}},
			},
		},
	}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ver := &v1beta1.ClusterImagePolicy{}
			if err := test.in.ConvertTo(context.Background(), ver); err != nil {
				t.Error("ConvertTo() =", err)
			}
			got := &ClusterImagePolicy{}
			if err := got.ConvertFrom(context.Background(), ver); err != nil {
				t.Error("ConvertFrom() =", err)
			}

			if diff := cmp.Diff(test.in, got); diff != "" {
				t.Error("roundtrip (-want, +got) =", diff)
			}
		})
	}
}

// TestConversionObjectMetaIsIndependent makes sure the resource identity held
// in ObjectMeta (name, UID, resourceVersion and the reference-typed labels and
// annotations) is deep-copied during conversion, so the two versions do not
// share backing storage and stay comparable across a conversion round-trip.
func TestConversionObjectMetaIsIndependent(t *testing.T) {
	in := &ClusterImagePolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "test-cip",
			Namespace:       "cosign-system",
			UID:             types.UID("deadbeef"),
			ResourceVersion: "42",
			Labels:          map[string]string{"a": "1"},
			Annotations:     map[string]string{"b": "2"},
		},
		Spec: ClusterImagePolicySpec{
			Images: []ImagePattern{{Glob: "*"}},
		},
	}

	ver := &v1beta1.ClusterImagePolicy{}
	if err := in.ConvertTo(context.Background(), ver); err != nil {
		t.Fatal("ConvertTo() =", err)
	}

	// The identity fields must survive the conversion.
	if ver.Name != in.Name || ver.UID != in.UID || ver.ResourceVersion != in.ResourceVersion {
		t.Errorf("identity not preserved: got name=%q uid=%q resourceVersion=%q",
			ver.Name, ver.UID, ver.ResourceVersion)
	}

	// Mutating the converted object must not leak back into the source.
	ver.Labels["a"] = "mutated"
	ver.Labels["new"] = "value"
	ver.Annotations["b"] = "mutated"
	if got := in.Labels["a"]; got != "1" {
		t.Errorf("source labels were aliased by the conversion: labels[a]=%q, want %q", got, "1")
	}
	if _, ok := in.Labels["new"]; ok {
		t.Errorf("source labels were aliased by the conversion: unexpected key %q", "new")
	}
	if got := in.Annotations["b"]; got != "2" {
		t.Errorf("source annotations were aliased by the conversion: annotations[b]=%q, want %q", got, "2")
	}

	// A pristine conversion round-trip must compare equal to the original input.
	roundTrip := &ClusterImagePolicy{}
	if err := roundTrip.ConvertFrom(context.Background(), mustConvertToV1Beta1(t, in)); err != nil {
		t.Fatal("ConvertFrom() =", err)
	}
	if diff := cmp.Diff(in, roundTrip); diff != "" {
		t.Error("roundtrip (-want, +got) =", diff)
	}
}

func mustConvertToV1Beta1(t *testing.T, in *ClusterImagePolicy) *v1beta1.ClusterImagePolicy {
	t.Helper()
	out := &v1beta1.ClusterImagePolicy{}
	if err := in.ConvertTo(context.Background(), out); err != nil {
		t.Fatal("ConvertTo() =", err)
	}
	return out
}

// TestConversionFromObjectMetaIsIndependent mirrors
// TestConversionObjectMetaIsIndependent for the v1beta1 -> v1alpha1 direction.
func TestConversionFromObjectMetaIsIndependent(t *testing.T) {
	source := &v1beta1.ClusterImagePolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "test-cip",
			UID:             types.UID("deadbeef"),
			ResourceVersion: "42",
			Labels:          map[string]string{"a": "1"},
			Annotations:     map[string]string{"b": "2"},
		},
		Spec: v1beta1.ClusterImagePolicySpec{
			Images: []v1beta1.ImagePattern{{Glob: "*"}},
		},
	}

	got := &ClusterImagePolicy{}
	if err := got.ConvertFrom(context.Background(), source); err != nil {
		t.Fatal("ConvertFrom() =", err)
	}

	if got.Name != source.Name || got.UID != source.UID || got.ResourceVersion != source.ResourceVersion {
		t.Errorf("identity not preserved: got name=%q uid=%q resourceVersion=%q",
			got.Name, got.UID, got.ResourceVersion)
	}

	// Mutating the converted object must not leak back into the source.
	got.Labels["a"] = "mutated"
	got.Labels["new"] = "value"
	got.Annotations["b"] = "mutated"
	if v := source.Labels["a"]; v != "1" {
		t.Errorf("source labels were aliased by the conversion: labels[a]=%q, want %q", v, "1")
	}
	if _, ok := source.Labels["new"]; ok {
		t.Errorf("source labels were aliased by the conversion: unexpected key %q", "new")
	}
	if v := source.Annotations["b"]; v != "2" {
		t.Errorf("source annotations were aliased by the conversion: annotations[b]=%q, want %q", v, "2")
	}
}

// Test v1beta1 -> v1alpha1 -> v1beta1
func TestConversionRoundTripV1beta1(t *testing.T) {
	tests := []struct {
		name string
		in   *v1beta1.ClusterImagePolicy
	}{{name: "simple configuration",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
			},
		},
	}, {name: "another",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
		},
	}, {name: "key, keyless, and static, regexp",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
				Authorities: []v1beta1.Authority{
					{Key: &v1beta1.KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Keyless: &v1beta1.KeylessRef{
						Identities: []v1beta1.Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:     &v1beta1.KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					}},
					{Static: &v1beta1.StaticRef{Action: "pass"}},
				},
			},
		},
	}, {name: "key, keyless, and static, regexp, policy",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
				Authorities: []v1beta1.Authority{
					{Key: &v1beta1.KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Keyless: &v1beta1.KeylessRef{
						Identities: []v1beta1.Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:     &v1beta1.KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					}},
					{Static: &v1beta1.StaticRef{Action: "pass"}},
				},
				Policy: &v1beta1.Policy{
					Type: "cue",
					Data: "cue language goes here",
				},
			},
		},
	}, {name: "key, keyless, and static, regexp, policy, fetchConfigFile, includeSpec",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
				Authorities: []v1beta1.Authority{
					{Key: &v1beta1.KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Keyless: &v1beta1.KeylessRef{
						Identities: []v1beta1.Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:     &v1beta1.KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					}},
					{Static: &v1beta1.StaticRef{Action: "pass"}},
				},
				Policy: &v1beta1.Policy{
					Type:            "cue",
					Data:            "cue language goes here",
					FetchConfigFile: ptr.Bool(true),
					IncludeSpec:     ptr.Bool(true),
				},
			},
		},
	}, {name: "key, keyless, and static, regexp, policy with cmref, fetchConfigFile, includeSpec",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
				Authorities: []v1beta1.Authority{
					{Key: &v1beta1.KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}},
						Attestations: []v1beta1.Attestation{{Policy: &v1beta1.Policy{
							Type: "rego",
							ConfigMapRef: &v1beta1.ConfigMapReference{
								Name: "cip-cmname",
								Key:  "cip-keyname",
							},
						},
						}}},
					{Keyless: &v1beta1.KeylessRef{
						Identities: []v1beta1.Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:     &v1beta1.KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					}},
					{Static: &v1beta1.StaticRef{Action: "pass"}},
				},
				Policy: &v1beta1.Policy{
					Type: "cue",
					ConfigMapRef: &v1beta1.ConfigMapReference{
						Name: "cmname",
						Key:  "keyname",
					},
					FetchConfigFile: ptr.Bool(true),
					IncludeSpec:     ptr.Bool(true),
				},
			},
		},
	}, {name: "key, keyless, and static, regexp, policy, fetchConfigFile, includeSpec, includeObjectMeta, includeTypeMeta",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
				Authorities: []v1beta1.Authority{
					{Key: &v1beta1.KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Keyless: &v1beta1.KeylessRef{
						Identities: []v1beta1.Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:     &v1beta1.KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					}},
					{Static: &v1beta1.StaticRef{Action: "pass"}},
				},
				Policy: &v1beta1.Policy{
					Type:              "cue",
					Data:              "cue language goes here",
					FetchConfigFile:   ptr.Bool(true),
					IncludeSpec:       ptr.Bool(true),
					IncludeObjectMeta: ptr.Bool(true),
					IncludeTypeMeta:   ptr.Bool(true),
				},
			},
		},
	}, {name: "key, keyless, source, and rfc3161timestamp, regexp",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
				Authorities: []v1beta1.Authority{
					{Key: &v1beta1.KeyRef{
						SecretRef: &v1.SecretReference{Name: "mysecret"}}},
					{Keyless: &v1beta1.KeylessRef{
						Identities: []v1beta1.Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:     &v1beta1.KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
					},
						RFC3161Timestamp: &v1beta1.RFC3161Timestamp{TrustRootRef: "trust-root-tsa-ref"},
					},
					{Sources: []v1beta1.Source{{
						OCI:                  "registry.example.com",
						TagPrefix:            ptr.String("sbom"),
						SignaturePullSecrets: []v1.LocalObjectReference{{Name: "sps-secret"}}}}},
				},
			},
		},
	}, {name: "key, keyless, and rfc3161timestamp, regexp",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
				Authorities: []v1beta1.Authority{
					{Keyless: &v1beta1.KeylessRef{
						Identities:        []v1beta1.Identity{{SubjectRegExp: "subjectregexp", IssuerRegExp: "issuerregexp"}},
						CACert:            &v1beta1.KeyRef{KMS: "kms", Data: "data", SecretRef: &v1.SecretReference{Name: "secret"}},
						InsecureIgnoreSCT: ptr.Bool(true),
					},
					},
				},
			},
		},
	}, {name: "match resources and top-level policy are preserved",
		in: &v1beta1.ClusterImagePolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-cip",
			},
			Spec: v1beta1.ClusterImagePolicySpec{
				Images: []v1beta1.ImagePattern{{Glob: "*"}},
				Authorities: []v1beta1.Authority{
					{Static: &v1beta1.StaticRef{Action: "pass"}},
				},
				Policy: &v1beta1.Policy{
					Type: "cue",
					Data: "cue language goes here",
				},
				Match: []v1beta1.MatchResource{{
					GroupVersionResource: metav1.GroupVersionResource{
						Group:    "apps",
						Version:  "v1",
						Resource: "deployments",
					},
					ResourceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"app": "demo"},
					},
				}},
			},
		},
	}}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ver := &ClusterImagePolicy{}
			if err := ver.ConvertFrom(context.Background(), test.in); err != nil {
				t.Error("ConvertDown() =", err)
			}
			got := &v1beta1.ClusterImagePolicy{}
			if err := ver.ConvertTo(context.Background(), got); err != nil {
				t.Error("ConvertUp() =", err)
			}

			if diff := cmp.Diff(test.in, got); diff != "" {
				t.Error("roundtrip (-want, +got) =", diff)
			}
		})
	}
}
