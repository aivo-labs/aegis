package antiartex

import "math"

// ComputeRequestEntropy calcule l'entropie de Shannon H(X) d'une charge utile HTTP.
func ComputeRequestEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	if len(s) > 4096 {
		s = s[:4096]
	}
	freqs := make(map[byte]int, 64)
	for i := 0; i < len(s); i++ {
		freqs[s[i]]++
	}
	n := float64(len(s))
	entropy := 0.0
	for _, count := range freqs {
		p := float64(count) / n
		entropy -= p * math.Log2(p)
	}
	return math.Round(entropy*100) / 100
}
