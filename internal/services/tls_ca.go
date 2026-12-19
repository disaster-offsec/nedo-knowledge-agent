package services

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
)

// NewTransportWithCA возвращает транспорт с дополнительным доверенным корневым CA.
// Нужен для провайдеров, чьи TLS-сертификаты выпущены УЦ, отсутствующим в
// системном хранилище (например, НУЦ Минцифры у GigaChat).
// Проверка сертификатов остаётся включённой: CA добавляется к системному пулу,
// а не отключает проверку (InsecureSkipVerify не используется).
func NewTransportWithCA(caPEM []byte) (http.RoundTripper, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("файл не содержит корректный PEM-сертификат")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	return transport, nil
}
