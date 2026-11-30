// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package predicates

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/policylabs/attestation"
	papi "github.com/policylabs/policy/api/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// A predicate built from a parsed message alone, as a signer builds one,
// must marshal to JSON its own parser reads back. The messages carry
// timestamps, which only protojson writes as the RFC 3339 strings a parser
// expects: encoding/json writes an object, and the statement signed around
// it could not be parsed again.
func TestMarshalJSONReadsBack(t *testing.T) {
	when := timestamppb.New(time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC))
	const rfc3339 = "2026-12-29T00:00:00Z"
	p := New()

	for _, c := range []struct {
		name      string
		predicate json.Marshaler
		parse     func([]byte) (attestation.Predicate, error)
	}{
		{
			"policy",
			&Policy{Parsed: &papi.Policy{Id: "p", Meta: &papi.Meta{Expiration: when}}},
			p.ParsePolicyPredicate,
		},
		{
			"policy set",
			&PolicySet{Parsed: &papi.PolicySet{Id: "s", Meta: &papi.PolicySetMeta{Expiration: when}}},
			p.ParsePolicySetPredicate,
		},
		{
			"policy group",
			&PolicyGroup{Parsed: &papi.PolicyGroup{Id: "g", Meta: &papi.PolicyGroupMeta{Expiration: when}}},
			p.ParsePolicyGroupPredicate,
		},
		{
			"result",
			&Result{Parsed: &papi.Result{Status: papi.StatusPASS, DateStart: when, DateEnd: when}},
			p.ParseResultPredicate,
		},
		{
			"result set",
			&ResultSet{Parsed: &papi.ResultSet{Status: papi.StatusPASS, DateStart: when, DateEnd: when}},
			p.ParseResultSetPredicate,
		},
		{
			"result group",
			&ResultGroup{Parsed: &papi.ResultGroup{Status: papi.StatusPASS, DateStart: when, DateEnd: when}},
			p.ParseResultGroupPredicate,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			data, err := json.Marshal(c.predicate)
			if err != nil {
				t.Fatalf("marshaling: %v", err)
			}
			if !strings.Contains(string(data), rfc3339) {
				t.Errorf("the timestamp is not written as %s: %s", rfc3339, data)
			}
			if _, err := c.parse(data); err != nil {
				t.Errorf("the parser does not read back what was marshaled: %v\n%s", err, data)
			}
		})
	}
}
