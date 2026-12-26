package proxy

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
)

type bufferedBody struct {
	raw           []byte
	rest          io.Reader
	truncated     bool
	viewTruncated bool
	encoding      string
	view          []byte
	decoded       bool
}

func readBufferedBody(reader io.Reader, header http.Header, maxRaw, maxDecoded int64) (*bufferedBody, error) {
	body := &bufferedBody{encoding: normalizeEncoding(header.Get("Content-Encoding"))}
	if reader == nil || reader == http.NoBody {
		body.decoded = true
		body.rest = http.NoBody
		return body, nil
	}
	raw, truncated, err := readUpTo(reader, maxRaw)
	if err != nil {
		return nil, err
	}
	body.truncated = truncated
	if truncated {
		body.raw = raw[:maxRaw]
		body.rest = io.MultiReader(bytes.NewReader(raw[maxRaw:]), reader)
	} else {
		body.raw = raw
		body.rest = http.NoBody
	}
	view, viewTruncated, decoded := decodeBodyView(body.raw, body.encoding, maxDecoded, truncated)
	body.view = view
	body.viewTruncated = viewTruncated
	body.decoded = decoded
	return body, nil
}

func newStreamingBody(header http.Header, rest io.Reader) *bufferedBody {
	return &bufferedBody{
		encoding:      normalizeEncoding(header.Get("Content-Encoding")),
		truncated:     true,
		rest:          rest,
		decoded:       true,
		viewTruncated: true,
	}
}

func (b *bufferedBody) BodyTruncated() bool {
	if b == nil {
		return false
	}
	return b.truncated || b.viewTruncated
}

func (b *bufferedBody) streamOriginal() io.Reader {
	if b == nil {
		return http.NoBody
	}
	if b.truncated && b.rest != nil {
		return io.MultiReader(bytes.NewReader(b.raw), b.rest)
	}
	return bytes.NewReader(b.raw)
}

func (b *bufferedBody) encodedModified() ([]byte, string, error) {
	if b == nil {
		return nil, "", nil
	}
	if b.encoding == "" {
		return append([]byte(nil), b.view...), "", nil
	}
	if !b.decoded {
		// The original encoding could not be decoded. Treat a JS replacement as
		// a plain body and remove Content-Encoding before sending it.
		return append([]byte(nil), b.view...), "", nil
	}
	encoded, err := encodeBody(b.view, b.encoding)
	if err != nil {
		return nil, "", err
	}
	return encoded, b.encoding, nil
}

func readUpTo(reader io.Reader, max int64) ([]byte, bool, error) {
	if max <= 0 {
		max = 2 * 1024 * 1024
	}
	data, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > max {
		return data, true, nil
	}
	return data, false, nil
}

func normalizeEncoding(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimSpace(strings.Split(value, ",")[0])
	switch value {
	case "gzip", "x-gzip":
		return "gzip"
	case "br":
		return "br"
	default:
		return value
	}
}

func decodeBodyView(raw []byte, encoding string, maxDecoded int64, rawTruncated bool) ([]byte, bool, bool) {
	if encoding == "" {
		if rawTruncated {
			return append([]byte(nil), raw...), true, true
		}
		return append([]byte(nil), raw...), false, true
	}
	if rawTruncated || len(raw) == 0 {
		return append([]byte(nil), raw...), rawTruncated, false
	}
	var reader io.Reader
	switch encoding {
	case "gzip":
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return append([]byte(nil), raw...), false, false
		}
		defer gz.Close()
		reader = gz
	case "br":
		reader = brotli.NewReader(bytes.NewReader(raw))
	default:
		return append([]byte(nil), raw...), false, false
	}
	if maxDecoded <= 0 {
		maxDecoded = 8 * 1024 * 1024
	}
	decoded, err := io.ReadAll(io.LimitReader(reader, maxDecoded+1))
	if err != nil {
		return append([]byte(nil), raw...), false, false
	}
	if int64(len(decoded)) > maxDecoded {
		return decoded[:maxDecoded], true, true
	}
	return decoded, false, true
}

func encodeBody(view []byte, encoding string) ([]byte, error) {
	switch encoding {
	case "":
		return append([]byte(nil), view...), nil
	case "gzip":
		var buf bytes.Buffer
		writer := gzip.NewWriter(&buf)
		if _, err := writer.Write(view); err != nil {
			writer.Close()
			return nil, err
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case "br":
		var buf bytes.Buffer
		writer := brotli.NewWriter(&buf)
		if _, err := writer.Write(view); err != nil {
			writer.Close()
			return nil, err
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	default:
		return nil, errors.New("unsupported content encoding: " + encoding)
	}
}

func setBodyHeaders(header http.Header, length int, encoding string) {
	if encoding == "" {
		header.Del("Content-Encoding")
	} else {
		header.Set("Content-Encoding", encoding)
	}
	header.Set("Content-Length", strconv.Itoa(length))
	header.Del("Transfer-Encoding")
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHop(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				header.Del(token)
			}
		}
	}
	for _, key := range hopByHopHeaders {
		header.Del(key)
	}
}

func copyHeader(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func cloneHTTPHeader(src http.Header) http.Header {
	if src == nil {
		return nil
	}
	dst := make(http.Header, len(src))
	for key, values := range src {
		dst[key] = append([]string(nil), values...)
	}
	return dst
}
