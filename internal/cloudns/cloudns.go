package cloudns

import (
	"fmt"
	"time"

	"github.com/go-acme/lego/v5/providers/dns/cloudns"

	"github.com/certimate-go/certimate/pkg/core"
)

type AccessConfig struct {
	AuthID       string `json:"authId"`
	AuthPassword string `json:"authPassword"`
	UseSubAuthID bool   `json:"useSubAuthId,omitempty"`
}

type ChallengerConfig struct {
	AccessConfig
	DnsPropagationTimeout int `json:"dnsPropagationTimeout,omitempty"`
	DnsTTL                int `json:"dnsTTL,omitempty"`
}

func NewChallenger(config *ChallengerConfig) (core.ACMEChallenger, error) {
	if config == nil {
		return nil, fmt.Errorf("the configuration of the acme challenge provider is nil")
	}

	providerConfig := cloudns.NewDefaultConfig()
	if config.UseSubAuthID {
		providerConfig.SubAuthID = config.AuthID
	} else {
		providerConfig.AuthID = config.AuthID
	}
	providerConfig.AuthPassword = config.AuthPassword
	if config.DnsPropagationTimeout != 0 {
		providerConfig.PropagationTimeout = time.Duration(config.DnsPropagationTimeout) * time.Second
	}
	if config.DnsTTL != 0 {
		providerConfig.TTL = config.DnsTTL
	}

	provider, err := cloudns.NewDNSProviderConfig(providerConfig)
	if err != nil {
		return nil, err
	}

	return provider, nil
}

func PropagationTiming() (time.Duration, time.Duration) {
	config := cloudns.NewDefaultConfig()
	return config.PropagationTimeout, config.PollingInterval
}
