package mainserver

import (
	"slices"
	"testing"

	"github.com/alastria/isbe-onboarding/types"
)

func TestCededSealConfig(t *testing.T) {
	cases := []struct {
		profile  types.Profile
		env      map[string]string
		holder   string
		policies []string
	}{
		{types.PROFILE_LOCAL, nil, alastriaOrganizationIdentifier, nil},
		{types.PROFILE_ISBE_DEV, nil, alastriaOrganizationIdentifier, nil},
		{types.PROFILE_ISBE_PRE, nil, "", nil},
		{types.PROFILE_ISBE_PRO, nil, "", nil},
		{types.PROFILE_ISBE_PRO, map[string]string{"CEDED_SEAL_HOLDER_ORG_ID": "VATES-B00000000"}, "VATES-B00000000", nil},
		{types.PROFILE_LOCAL, map[string]string{"CEDED_SEAL_HOLDER_ORG_ID": "off"}, "", nil},
		{types.PROFILE_LOCAL, map[string]string{"CEDED_SEAL_POLICY_OIDS": " 1.2.3 , ,4.5.6"}, alastriaOrganizationIdentifier, []string{"1.2.3", "4.5.6"}},
	}
	for _, tc := range cases {
		cfg := cededSealConfig(tc.profile, func(k string) string { return tc.env[k] })
		if cfg.HolderOrganizationIdentifier != tc.holder || !slices.Equal(cfg.PolicyOIDs, tc.policies) || cfg.Enabled() != (tc.holder != "") {
			t.Errorf("%s %v: got %+v", tc.profile, tc.env, cfg)
		}
	}
}
