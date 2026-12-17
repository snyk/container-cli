// © 2023-2026 Snyk Limited All rights reserved.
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

package sbom

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func Test_DepGraphMetadata_GivenImageName_ShouldReturnNameAndVersion(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	testCases := []struct {
		name        string
		image       string
		wantName    string
		wantVersion string
	}{
		{name: "name only", image: "alpine", wantName: "alpine", wantVersion: ""},
		{name: "name and tag", image: "alpine:3.17.0", wantName: "alpine", wantVersion: "3.17.0"},
		{
			name:        "registry, path and tag",
			image:       "registry.example.com:5000/team/app:v1",
			wantName:    "registry.example.com:5000/team/app",
			wantVersion: "v1",
		},
		{name: "name and digest", image: "alpine@" + digest, wantName: "alpine", wantVersion: digest},
		{name: "name, tag and digest", image: "alpine:3.17.0@" + digest, wantName: "alpine", wantVersion: digest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			name, version, err := depGraphMetadata(tc.image)

			require.NoError(t, err)
			require.Equal(t, tc.wantName, name)
			require.Equal(t, tc.wantVersion, version)
		})
	}
}

func Test_DepGraphMetadata_GivenInvalidImageName_ShouldReturnError(t *testing.T) {
	_, _, err := depGraphMetadata("AlpINE:3.17.0")

	require.ErrorContains(t, err, "could not parse container name")
}
