package analyzer

// AuthoritativeCheckResult stores the AA flag observed from one server.
// A nil Authoritative means that no response was available to evaluate.
type AuthoritativeCheckResult struct {
	Server        string `json:"server"`
	Authoritative *bool  `json:"authoritative,omitempty"`
	Error         string `json:"error,omitempty"`
}

// AuthoritativeDiagnosis stores the domain-level authority diagnosis.
type AuthoritativeDiagnosis struct {
	AllAuthoritative        bool                       `json:"all_authoritative"`
	NonAuthoritativeServers []AuthoritativeCheckResult `json:"non_authoritative_servers"`
	UnverifiableServers     []AuthoritativeCheckResult `json:"unverifiable_servers"`
}

// ValidateAuthoritativeFlags evaluates the AA flag for each server response.
func ValidateAuthoritativeFlags(results []AuthoritativeCheckResult) AuthoritativeDiagnosis {
	diagnosis := AuthoritativeDiagnosis{
		NonAuthoritativeServers: []AuthoritativeCheckResult{},
		UnverifiableServers:     []AuthoritativeCheckResult{},
	}
	for _, result := range results {
		if result.Authoritative == nil || (result.Error != "" && *result.Authoritative) {
			diagnosis.UnverifiableServers = append(diagnosis.UnverifiableServers, result)
		}
		if result.Authoritative != nil && !*result.Authoritative {
			diagnosis.NonAuthoritativeServers = append(diagnosis.NonAuthoritativeServers, result)
		}
	}
	diagnosis.AllAuthoritative = len(results) > 0 &&
		len(diagnosis.UnverifiableServers) == 0 &&
		len(diagnosis.NonAuthoritativeServers) == 0
	return diagnosis
}
