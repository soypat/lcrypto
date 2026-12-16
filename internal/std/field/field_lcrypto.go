package field

// MontgomeryFromEdwardsY sets v to u = (1+y)/(1-y), the Montgomery u of the Edwards
// point with y encoded in b, RFC 7748 section 4.1. The sign bit of b is ignored.
func (v *Element) MontgomeryFromEdwardsY(b []byte) (*Element, error) {
	var y, one, num, den Element
	if _, err := y.SetBytes(b); err != nil {
		return nil, errInvalidFieldElementInputSize
	}
	one.One()
	num.Add(&one, &y)
	den.Subtract(&one, &y)
	den.Invert(&den)
	return v.Multiply(&num, &den), nil
}
