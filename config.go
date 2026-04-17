package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const defaultConfigPath = "config.yaml"

type appConfig struct {
	SAML samlConfig `yaml:"saml"`
}

type samlConfig struct {
	PublicBaseURL string `yaml:"public_base_url"`
}

func loadConfig(path string) (appConfig, error) {
	var cfg appConfig

	body, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(body, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %q: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return cfg, err
	}

	cfg.SAML.PublicBaseURL = strings.TrimRight(cfg.SAML.PublicBaseURL, "/")
	return cfg, nil
}

func (c appConfig) validate() error {
	if strings.TrimSpace(c.SAML.PublicBaseURL) == "" {
		return fmt.Errorf("config saml.public_base_url is required")
	}

	parsed, err := url.Parse(c.SAML.PublicBaseURL)
	if err != nil {
		return fmt.Errorf("parse saml.public_base_url: %w", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return fmt.Errorf("config saml.public_base_url must be an absolute url")
	}

	return nil
}

func (c appConfig) samlEntityID() string {
	return c.SAML.PublicBaseURL + "/saml/metadata"
}

func (c appConfig) samlSSOURL() string {
	return c.SAML.PublicBaseURL + "/saml/sso"
}
