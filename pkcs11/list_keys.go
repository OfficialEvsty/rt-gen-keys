package pcks11

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"github.com/miekg/pkcs11"
	"math/big"
)

func bytesToUlong(b []byte) uint {
	var v uint
	for i := len(b) - 1; i >= 0; i-- {
		v = v<<8 | uint(b[i])
	}
	return v
}

func GetPrivateHandleKey(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, keyLabel string) (pkcs11.ObjectHandle, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, keyLabel),
	}
	err := ctx.FindObjectsInit(session, template)
	if err != nil {
		return 0, err
	}

	objs, _, err := ctx.FindObjects(session, 10)
	if err != nil {
		return 0, err
	}

	err = ctx.FindObjectsFinal(session)
	if err != nil {
		return 0, err
	}

	if len(objs) == 0 {
		return 0, errors.New("private key not found")
	}

	privHandle := objs[0]
	return privHandle, nil
}

func GetPublicKey(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, keyLabel string) (*rsa.PublicKey, error) {
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, keyLabel),
	}

	err := ctx.FindObjectsInit(session, template)
	if err != nil {
		fmt.Println(err)
	}
	objs, _, err := ctx.FindObjects(session, 1)
	err = ctx.FindObjectsFinal(session)
	if err != nil {
		fmt.Println(err)
	}

	pubKeyHandle := objs[0]
	attrs, err := ctx.GetAttributeValue(session, pubKeyHandle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_MODULUS, nil),
		pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, nil),
	})

	modulus := new(big.Int).SetBytes(attrs[0].Value)
	exponent := new(big.Int).SetBytes(attrs[1].Value)

	pubKey := &rsa.PublicKey{
		N: modulus,
		E: int(exponent.Int64()),
	}
	return pubKey, nil
}

func GetKeys() ([]KeyInfo, error) {
	p := pkcs11.New("/Library/Aktiv Co/Rutoken ECP/rtpkcs11ecp.framework/Versions/2.18.1.0/rtpkcs11ecp")
	if p == nil {
		return nil, fmt.Errorf("cannot load pkcs11 module")
	}
	defer p.Destroy()

	if err := p.Initialize(); err != nil {
		return nil, fmt.Errorf("initialize failed: %w", err)
	}
	defer func() {
		err := p.Finalize()
		if err != nil {
			fmt.Printf("Failed to finalize PKCS11 instance: %v\n", err)
		}
	}()
	slots, err := p.GetSlotList(true)
	if err != nil {
		return nil, fmt.Errorf("get slot list failed: %w", err)
	}
	if len(slots) == 0 {
		return nil, fmt.Errorf("no slots found")
	}
	slot := slots[0]
	session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return nil, fmt.Errorf("open session failed: %w", err)
	}
	defer func() {
		err = p.CloseSession(session)
		if err != nil {
			fmt.Printf("Failed to close session: %v\n", err)
		}
	}()
	err = p.Login(session, pkcs11.CKU_USER, "12345678")
	if err != nil {
		return nil, fmt.Errorf("login failed: %w", err)
	}
	keys, err := ListKeys(p, session)
	if err != nil {
		return nil, fmt.Errorf("list keys failed: %w", err)
	}
	return keys, nil
}

type KeyInfo struct {
	Handle pkcs11.ObjectHandle
	Class  string
	ID     []byte
	Label  string
	Type   string
}

func ListKeys(ctx *pkcs11.Ctx, session pkcs11.SessionHandle) ([]KeyInfo, error) {
	var result []KeyInfo

	for _, class := range []uint{pkcs11.CKO_PRIVATE_KEY, pkcs11.CKO_PUBLIC_KEY} {
		template := []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, class),
		}

		if err := ctx.FindObjectsInit(session, template); err != nil {
			return nil, err
		}

		objs, _, err := ctx.FindObjects(session, 100)
		ctx.FindObjectsFinal(session)
		if err != nil {
			return nil, err
		}

		for _, h := range objs {
			attrs, err := ctx.GetAttributeValue(session, h, []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
				pkcs11.NewAttribute(pkcs11.CKA_LABEL, nil),
				pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, nil),
			})
			if err != nil {
				continue
			}

			info := KeyInfo{
				Handle: h,
				ID:     attrs[0].Value,
				Label:  string(attrs[1].Value),
			}

			if class == pkcs11.CKO_PRIVATE_KEY {
				info.Class = "PRIVATE"
			} else {
				info.Class = "PUBLIC"
			}
			keyType := bytesToUlong(attrs[2].Value)
			switch keyType {
			case pkcs11.CKK_RSA:
				info.Type = "RSA"
			case pkcs11.CKK_EC:
				info.Type = "EC"
			case pkcs11.CKK_GOSTR3410:
				info.Type = "GOST"
			default:
				info.Type = "UNKNOWN"
			}

			result = append(result, info)
		}
	}

	return result, nil
}
