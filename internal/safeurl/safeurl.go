// Package safeurl keeps credentials out of error messages.
package safeurl

import (
	"errors"
	"net/url"
)

// ParseError strips the URL from a net/url parse error. The message of a
// *url.Error quotes the whole URL, and share links carry UUIDs and passwords.
// The cause stays available through errors.Is and errors.As.
func ParseError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
