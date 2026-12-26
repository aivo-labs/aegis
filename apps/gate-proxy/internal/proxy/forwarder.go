package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Forwarder définit l'interface de transfert HTTP vers un service upstream (Backend, Web, ou client).
type Forwarder interface {
	Forward(
		w http.ResponseWriter,
		r *http.Request,
		targetBase string,
		clientIP string,
		protectionEnabled bool,
		effectiveBytes int,
		bufferedBody []byte,
		additionalHeaders http.Header,
	)
}

// HTTPForwarder implémente Forwarder sur le transport HTTP natif Go avec pool de connexions.
type HTTPForwarder struct {
	client *http.Client
}

// NewHTTPForwarder crée un forwarder haute performance sans suivi automatique des redirections 3xx.
func NewHTTPForwarder() *HTTPForwarder {
	return &HTTPForwarder{
		client: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Forward rejoue la requête inspectée vers l'upstream cible et copie la réponse vers le client.
func (f *HTTPForwarder) Forward(
	w http.ResponseWriter,
	r *http.Request,
	targetBase string,
	clientIP string,
	protectionEnabled bool,
	effectiveBytes int,
	bufferedBody []byte,
	additionalHeaders http.Header,
) {
	baseURL, err := url.Parse(targetBase)
	if err != nil {
		writeBadGateway(w, targetBase)
		return
	}

	targetURL := baseURL.ResolveReference(&url.URL{
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	})

	var bodyReader io.Reader
	if len(bufferedBody) > 0 {
		bodyReader = bytes.NewReader(bufferedBody)
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), bodyReader)
	if err != nil {
		writeBadGateway(w, targetBase)
		return
	}

	for k, vals := range r.Header {
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}
	for k, vals := range additionalHeaders {
		outReq.Header.Del(k)
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}

	outReq.Header.Set("X-Forwarded-For", clientIP)
	if protectionEnabled {
		outReq.Header.Set("X-Aegis-Verified", "true")
	} else {
		outReq.Header.Set("X-Aegis-Verified", "bypass-unprotected")
	}
	outReq.Header.Set("X-Aegis-Payload-Bytes", strconv.Itoa(effectiveBytes))
	outReq.Host = baseURL.Host
	outReq.ContentLength = int64(len(bufferedBody))

	resp, err := f.client.Do(outReq)
	if err != nil {
		writeBadGateway(w, targetBase)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func writeBadGateway(w http.ResponseWriter, targetBase string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":   502,
		"error":    "Bad Gateway - Upstream indisponible",
		"upstream": targetBase,
	})
}
