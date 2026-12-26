// Package egress forwards OpenAI-compatible requests to upstream TEE instances verified against the measured policy.
package egress

import (
	"fmt"
	"io"
	"net/url"

	"gopkg.in/yaml.v3"

	"github.com/sealedin/gateway/router/egress/chutes"
)

// Policy is egress/policy.yaml: the upstream hosts and the measurement allowlists.
type Policy struct {
	Provider string `yaml:"provider"`
	Hosts    struct {
		API     string `yaml:"api"`
		Catalog string `yaml:"catalog"`
	} `yaml:"hosts"`
	Upstream chutes.Policy `yaml:",inline"`
}

// LoadPolicy decodes and validates a policy; a policy that fails here must not start the egress.
func LoadPolicy(r io.Reader) (Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("egress: policy: %w", err)
	}
	return p, p.Validate()
}

// Validate checks the shape: a known provider, https hosts, and allowlists that pin something.
func (p Policy) Validate() error {
	if p.Provider != "chutes" {
		return fmt.Errorf("egress: policy provider %q unsupported", p.Provider)
	}
	for name, host := range map[string]string{"api": p.Hosts.API, "catalog": p.Hosts.Catalog} {
		u, err := url.Parse(host)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.String() != "https://"+u.Host {
			return fmt.Errorf("egress: policy host %s %q must be a bare https origin", name, host)
		}
	}
	return p.Upstream.Validate()
}
