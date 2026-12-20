package service

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aivo-labs/aegis/backend/internal/domain"
)

const (
	DefaultCertFrFeedURL     = "https://www.cert.cyber.gouv.fr/alerte/feed/"
	DefaultCertFrAvisFeedURL = "https://www.cert.cyber.gouv.fr/avis/feed/"
)

var (
	cveRegex       = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
	alertRegex     = regexp.MustCompile(`CERTFR-\d{4}-(ALE|AVI)-\d{3,5}`)
	cvssScoreRegex = regexp.MustCompile(`(?:\|\s*\[?)(10\.0|[0-9]\.[0-9])(?:\]?\s*(?:\(|\|))`)
)

// CertFrRss modélise la racine du flux RSS 2.0 XML émis par l'ANSSI / CERT-FR.
type CertFrRss struct {
	XMLName xml.Name      `xml:"rss"`
	Channel CertFrChannel `xml:"channel"`
}

type CertFrChannel struct {
	Title     string       `xml:"title"`
	LastBuild string       `xml:"lastBuildDate"`
	Items     []CertFrItem `xml:"item"`
}

type CertFrItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
	PubDate     string `xml:"pubDate"`
	Guid        string `xml:"guid"`
}

// CertFrAdvisoryJSON modélise la réponse JSON officielle de l'API ANSSI/CERT-FR (/avis/<ref>/json/ ou /alerte/<ref>/json/).
type CertFrAdvisoryJSON struct {
	Reference       string `json:"reference"`
	Title           string `json:"title"`
	Summary         string `json:"summary"`
	Content         string `json:"content"`
	AffectedSystems []struct {
		Description string `json:"description"`
		Product     struct {
			Name   string `json:"name"`
			Vendor struct {
				Name string `json:"name"`
			} `json:"vendor"`
		} `json:"product"`
	} `json:"affected_systems"`
	CVEs []struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"cves"`
	Risks []struct {
		Description string `json:"description"`
	} `json:"risks"`
	Links []struct {
		Title string `json:"title"`
		URL   string `json:"url"`
	} `json:"links"`
}

// CertFrSyncReport résume l'exécution d'une synchronisation CERT-FR souveraine.
type CertFrSyncReport struct {
	SyncedAt       string `json:"synced_at"`
	FeedSource     string `json:"feed_source"`
	AlertsParsed   int    `json:"alerts_parsed"`
	NewIngested    int    `json:"new_ingested"`
	AlreadyCurated int    `json:"already_curated"`
	DurationMs     int64  `json:"duration_ms"`
}

type enrichedCertFrItem struct {
	item   CertFrItem
	detail *CertFrAdvisoryJSON
}

// SyncCertFrFromReader parse un flux XML CERT-FR depuis n'importe quel io.Reader (testable sans réseau).
func (s *CveService) SyncCertFrFromReader(r io.Reader, lang string) (*CertFrSyncReport, error) {
	return s.syncCertFrFromItems(context.Background(), nil, r, DefaultCertFrFeedURL, lang, false)
}

func (s *CveService) fetchCertFrFeed(ctx context.Context, feedURL string) ([]CertFrItem, error) {
	if strings.TrimSpace(feedURL) == "" {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, fmt.Errorf("création requête CERT-FR échouée: %w", err)
	}
	req.Header.Set("User-Agent", "Aegis-SOC-ThreatIntel/1.4 (ANSSI-CERT-FR Sovereign Ingestion)")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("réponse HTTP CERT-FR invalide (%s): %s", feedURL, resp.Status)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("lecture flux XML CERT-FR échouée: %w", err)
	}

	var rss CertFrRss
	if err := xml.Unmarshal(data, &rss); err != nil {
		return nil, fmt.Errorf("désérialisation XML CERT-FR échouée: %w", err)
	}
	return rss.Channel.Items, nil
}

func (s *CveService) fetchCertFrAdvisoryJSON(ctx context.Context, itemLink string) *CertFrAdvisoryJSON {
	link := strings.TrimSpace(itemLink)
	if !strings.HasPrefix(link, "http://") && !strings.HasPrefix(link, "https://") {
		return nil
	}
	jsonURL := strings.TrimRight(link, "/") + "/json/"

	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, jsonURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Aegis-SOC-ThreatIntel/1.4 (ANSSI-CERT-FR Sovereign Ingestion)")
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil
	}

	var detail CertFrAdvisoryJSON
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&detail); err != nil {
		return nil
	}
	return &detail
}

func parseHighestCVSS(content string) (string, float64) {
	matches := cvssScoreRegex.FindAllStringSubmatch(content, -1)
	best := 0.0
	bestStr := ""
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		if v, err := strconv.ParseFloat(m[1], 64); err == nil && v > best && v <= 10.0 {
			best = v
			bestStr = fmt.Sprintf("%.1f", v)
		}
	}
	return bestStr, best
}

func (s *CveService) syncCertFrFromItems(
	ctx context.Context,
	items []CertFrItem,
	r io.Reader,
	feedSource string,
	lang string,
	enrichJSON bool,
) (*CertFrSyncReport, error) {
	start := time.Now()

	if r != nil {
		data, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("lecture flux XML CERT-FR échouée: %w", err)
		}
		var rss CertFrRss
		if err := xml.Unmarshal(data, &rss); err != nil {
			return nil, fmt.Errorf("désérialisation XML CERT-FR échouée: %w", err)
		}
		items = rss.Channel.Items
	}

	curatedSet := make(map[string]bool, len(CatalogDefinitions)*2)
	for _, def := range CatalogDefinitions {
		curatedSet[def.ID] = true
		curatedSet[def.CVEID] = true
	}

	// Snapshot des CVE et références CERT-FR déjà ingérées pour éviter les appels JSON redondants
	s.mu.RLock()
	existingIDsSnapshot := make(map[string]bool, len(s.dynamicCves)*2)
	existingRefsSnapshot := make(map[string]bool, len(s.dynamicCves))
	for _, d := range s.dynamicCves {
		existingIDsSnapshot[d.ID] = true
		existingIDsSnapshot[d.CVEID] = true
		if ref := alertRegex.FindString(d.Component + " " + d.Vector + " " + d.ID); ref != "" {
			existingRefsSnapshot[ref] = true
		}
	}
	s.mu.RUnlock()

	// Enrichissement concurrent borné via l'API JSON officielle du CERT-FR pour les nouveaux avis/alertes
	enriched := make([]enrichedCertFrItem, len(items))
	for i, it := range items {
		enriched[i] = enrichedCertFrItem{item: it}
	}

	if enrichJSON && len(items) > 0 {
		sem := make(chan struct{}, 6)
		var wg sync.WaitGroup
		for i := range enriched {
			it := enriched[i].item
			ref := alertRegex.FindString(it.Title + " " + it.Link)
			if ref != "" && existingRefsSnapshot[ref] {
				continue
			}
			// Si le flux RSS ne contient pas déjà les CVE (cas standard des Avis CERT-FR), on enrichit via /json/
			wg.Add(1)
			go func(idx int, link string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				enriched[idx].detail = s.fetchCertFrAdvisoryJSON(ctx, link)
			}(i, it.Link)
		}
		wg.Wait()
	}

	s.mu.Lock()

	existingDynamic := make(map[string]bool, len(s.dynamicCves)*2)
	for _, d := range s.dynamicCves {
		existingDynamic[d.ID] = true
		existingDynamic[d.CVEID] = true
	}

	newIngested := 0
	alreadyCurated := 0
	var newIngestedList []domain.CVEWarning

	for _, entry := range enriched {
		item := entry.item
		detail := entry.detail

		alertRef := alertRegex.FindString(item.Title + " " + item.Link)
		if alertRef == "" && detail != nil && detail.Reference != "" {
			alertRef = detail.Reference
		}
		if alertRef == "" {
			alertRef = "CERT-FR"
		}

		// Si cette référence CERT-FR a déjà été ingérée (ex: enrichie sous son ID CVE lors d'une synchro précédente), on l'ignore.
		if alertRef != "CERT-FR" && existingRefsSnapshot[alertRef] && detail == nil {
			continue
		}

		// Collecte dédupliquée des identifiants CVE (RSS + JSON ANSSI)
		cveSeen := make(map[string]bool)
		var cves []string
		addCVE := func(id string) {
			id = strings.TrimSpace(id)
			if id == "" || cveSeen[id] {
				return
			}
			cveSeen[id] = true
			cves = append(cves, id)
		}

		for _, c := range cveRegex.FindAllString(item.Title+" "+item.Description, -1) {
			addCVE(c)
		}
		if detail != nil {
			for _, c := range detail.CVEs {
				addCVE(c.Name)
			}
		}

		// Si un avis regroupe plus de 3 CVE (ex. bulletin noyau Linux / Microsoft mensuel),
		// on le regroupe sous sa référence CERT-FR unique tout en mentionnant les CVE dans le résumé.
		var extraCveSummary string
		if len(cves) > 3 {
			extraCveSummary = fmt.Sprintf(" [%d CVE : %s, …]", len(cves), strings.Join(cves[:3], ", "))
			cves = []string{alertRef}
		} else if len(cves) == 0 {
			cves = []string{alertRef}
		}

		cleanDesc := strings.TrimSpace(item.Description)
		if detail != nil && strings.TrimSpace(detail.Summary) != "" {
			cleanDesc = strings.TrimSpace(detail.Summary)
		}
		cleanDesc = strings.ReplaceAll(cleanDesc, `\[`, "")
		cleanDesc = strings.ReplaceAll(cleanDesc, `\]`, "")
		cleanDesc = strings.ReplaceAll(cleanDesc, `**`, "")
		cleanDesc = strings.ReplaceAll(cleanDesc, `*`, "")
		if extraCveSummary != "" {
			cleanDesc += extraCveSummary
		}

		pubDate := time.Now().Format("2006-01-02")
		if item.PubDate != "" {
			if parsedT, err := time.Parse(time.RFC1123, item.PubDate); err == nil {
				pubDate = parsedT.Format("2006-01-02")
			} else if parsedT, err := time.Parse(time.RFC1123Z, item.PubDate); err == nil {
				pubDate = parsedT.Format("2006-01-02")
			}
		}

		// Extraction du composant, des versions affectées et du score CVSS réel depuis le JSON ANSSI
		component := fmt.Sprintf("CERT-FR ANSSI (%s)", alertRef)
		affectedVersions := "Consulter l'avis officiel " + alertRef
		cvssStr := "8.5"
		cvssVal := 0.0

		if detail != nil {
			if len(detail.AffectedSystems) > 0 {
				var sysDescs []string
				productName := ""
				for idx, sys := range detail.AffectedSystems {
					if productName == "" && strings.TrimSpace(sys.Product.Name) != "" {
						productName = strings.TrimSpace(sys.Product.Name)
					}
					if idx < 3 && strings.TrimSpace(sys.Description) != "" {
						sysDescs = append(sysDescs, strings.TrimSpace(sys.Description))
					}
				}
				if productName != "" {
					component = fmt.Sprintf("%s (%s)", productName, alertRef)
				}
				if len(sysDescs) > 0 {
					affectedVersions = strings.Join(sysDescs, " ; ")
				}
			}
			if parsedStr, parsedVal := parseHighestCVSS(detail.Content); parsedStr != "" {
				cvssStr = parsedStr
				cvssVal = parsedVal
			}
		}

		severity := "HIGH"
		lowerAll := strings.ToLower(item.Title + " " + cleanDesc)
		if cvssVal >= 9.0 ||
			strings.Contains(lowerAll, "critique") ||
			strings.Contains(lowerAll, "code arbitraire") ||
			strings.Contains(lowerAll, "rce") ||
			strings.Contains(lowerAll, "activement exploit") {
			severity = "CRITICAL"
			if cvssVal == 0.0 {
				cvssStr = "9.0"
			}
		} else if cvssVal > 0 && cvssVal < 7.0 {
			severity = "MEDIUM"
		}

		advisoryTypeFR := "Alerte officielle"
		advisoryTypeEN := "Official"
		if strings.Contains(alertRef, "-AVI-") {
			advisoryTypeFR = "Avis officiel"
			advisoryTypeEN = "Official advisory"
		}

		for _, cveID := range cves {
			cveID = strings.TrimSpace(cveID)
			if curatedSet[cveID] {
				alreadyCurated++
				continue
			}
			if existingDynamic[cveID] {
				continue
			}

			newWarn := domain.CVEWarning{
				ID:               cveID,
				CVEID:            cveID,
				Name:             item.Title,
				Severity:         severity,
				CVSS:             cvssStr,
				Component:        component,
				AffectedVersions: affectedVersions,
				Title:            item.Title,
				Description:      cleanDesc,
				Vector:           "RÉSEAU / CERT-FR (" + item.Link + ")",
				Remediation: func() string {
					if strings.ToLower(lang) == "en" {
						return fmt.Sprintf("%s CERT-FR (ANSSI). Remediation procedure under qualification in Aegis Lab: %s", advisoryTypeEN, item.Link)
					}
					return fmt.Sprintf("%s CERT-FR (ANSSI). Procédure de remédiation en cours de qualification dans Aegis Lab : %s", advisoryTypeFR, item.Link)
				}(),
				BlockedByAegis:      false,
				IsActiveDefense:     false,
				CoverageStatus:      "PENDING_VERIFICATION",
				VirtualPatchRuleID:  "QUALIFICATION-EN-COURS",
				VirtualPatchSummary: func() string {
					if strings.ToLower(lang) == "en" {
						return "Procedure under verification (Aegis Lab). Impact analysis and Virtual Patch currently being formulated."
					}
					return "Procédure en cours de vérification (Aegis Lab). Analyse d'impact et Virtual Patch en cours de formulation."
				}(),
				RootFixProcedure: func() []string {
					if strings.ToLower(lang) == "en" {
						return []string{
							"Review official CERT-FR advisory: " + item.Link,
							"Apply vendor patches or workarounds as recommended by CERT-FR.",
							"Detailed Aegis Virtual Patch and verification procedure currently under qualification in Aegis Lab.",
						}
					}
					return []string{
						"Consulter l'avis officiel du CERT-FR : " + item.Link,
						"Appliquer les préconisations du CERT-FR ou les correctifs éditeurs dès disponibilité.",
						"Procédure détaillée et règle Virtual Patch en cours de vérification par les ingénieurs Aegis.",
					}
				}(),
				VerificationProbe: func() string {
					if strings.ToLower(lang) == "en" {
						return "# Verification probe currently being drafted in Aegis Lab for " + cveID
					}
					return "# Sonde de vérification en cours d'élaboration dans Aegis Lab pour " + cveID
				}(),
				CISAKEV:     strings.Contains(lowerAll, "activement exploit"),
				PublishedAt: pubDate,
			}

			s.dynamicCves = append(s.dynamicCves, newWarn)
			existingDynamic[cveID] = true
			newIngested++
			newIngestedList = append(newIngestedList, newWarn)
		}
	}

	report := &CertFrSyncReport{
		SyncedAt:       time.Now().UTC().Format(time.RFC3339),
		FeedSource:     feedSource,
		AlertsParsed:   len(items),
		NewIngested:    newIngested,
		AlreadyCurated: alreadyCurated,
		DurationMs:     time.Since(start).Milliseconds(),
	}

	s.lastSyncReport = report
	s.mu.Unlock()

	// Persistance asynchrone / post-verrou en base de données
	for _, warn := range newIngestedList {
		if err := s.PersistDynamicCve(warn); err != nil {
			log.Printf("⚠️ [CVE Service] Erreur de persistance SQL pour %s: %v", warn.ID, err)
		}
	}

	return report, nil
}

// SyncCertFr télécharge en direct les flux RSS CERT-FR (Alertes + Avis) depuis cert.cyber.gouv.fr
// et enrichit les nouveaux avis via l'API JSON publique de l'ANSSI.
func (s *CveService) SyncCertFr(ctx context.Context, lang string) (*CertFrSyncReport, error) {
	var allItems []CertFrItem
	var sources []string

	alertItems, errAlert := s.fetchCertFrFeed(ctx, s.certFrURL)
	if errAlert != nil {
		log.Printf("⚠️ [Aegis CERT-FR Sync] Flux Alertes indisponible (%v).", errAlert)
	} else {
		allItems = append(allItems, alertItems...)
		sources = append(sources, s.certFrURL)
	}

	avisItems, errAvis := s.fetchCertFrFeed(ctx, s.certFrAvisURL)
	if errAvis != nil {
		log.Printf("⚠️ [Aegis CERT-FR Sync] Flux Avis indisponible (%v).", errAvis)
	} else {
		allItems = append(allItems, avisItems...)
		sources = append(sources, s.certFrAvisURL)
	}

	if len(sources) == 0 {
		log.Printf("⚠️ [Aegis CERT-FR Sync] Aucun flux CERT-FR joignable. Utilisation du catalogue local.")
		return &CertFrSyncReport{
			SyncedAt:       time.Now().UTC().Format(time.RFC3339),
			FeedSource:     s.certFrURL + " + " + s.certFrAvisURL,
			AlertsParsed:   0,
			NewIngested:    0,
			AlreadyCurated: len(CatalogDefinitions),
			DurationMs:     0,
		}, nil
	}

	return s.syncCertFrFromItems(ctx, allItems, nil, strings.Join(sources, " + "), lang, true)
}
