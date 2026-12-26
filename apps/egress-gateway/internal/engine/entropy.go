package engine

import (
	"math"
	"strings"
)

// CalculateShannonEntropy calcule l'entropie de Shannon (en bits/caractère, arrondie à 2 décimales)
// des labels d'un nom de domaine (hors TLD) afin de détecter les DGA et le tunneling DNS.
func CalculateShannonEntropy(fqdn string) float64 {
	cleanInput := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	parts := strings.Split(cleanInput, ".")
	targetLabel := cleanInput
	if len(parts) > 1 {
		targetLabel = strings.Join(parts[:len(parts)-1], "")
	}

	var b strings.Builder
	b.Grow(len(targetLabel))
	for i := 0; i < len(targetLabel); i++ {
		c := targetLabel[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}

	cleanStr := b.String()
	if len(cleanStr) == 0 {
		return 0
	}

	freqs := make(map[byte]int, 36)
	for i := 0; i < len(cleanStr); i++ {
		freqs[cleanStr[i]]++
	}

	length := float64(len(cleanStr))
	entropy := 0.0
	for _, count := range freqs {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}

	return math.Round(entropy*100) / 100
}
