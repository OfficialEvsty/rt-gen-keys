package pcks11

import (
	"fmt"
	"github.com/miekg/pkcs11"
	"log"
)

func GenerateGOSTKeyPair() error {
	p := pkcs11.New("/Library/Aktiv Co/Rutoken ECP/rtpkcs11ecp.framework/Versions/2.18.1.0/rtpkcs11ecp")
	if p == nil {
		return fmt.Errorf("cannot load pkcs11 module")
	}
	defer p.Destroy()

	if err := p.Initialize(); err != nil {
		return fmt.Errorf("initialize failed: %w", err)
	}
	defer func() {
		err := p.Finalize()
		if err != nil {
			fmt.Printf("Failed to finalize PKCS11 instance: %v\n", err)
		}
	}()
	slots, err := p.GetSlotList(true)
	if err != nil {
		return fmt.Errorf("get slot list failed: %w", err)
	}
	if len(slots) == 0 {
		return fmt.Errorf("no slots found")
	}
	slot := slots[0]
	session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("open session failed: %w", err)
	}
	defer func() {
		err = p.CloseSession(session)
		if err != nil {
			fmt.Printf("Failed to close session: %v\n", err)
		}
	}()

	err = p.Login(session, pkcs11.CKU_USER, "12345678")
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}

	keyID := []byte{2}

	// ГОСТ Р 34 10 (данные взяты с хабра)
	gostr3410 := []byte{
		0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x23, 0x01,
	}

	pubTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_GOSTR3410),
		pkcs11.NewAttribute(pkcs11.CKA_GOSTR3410_PARAMS, gostr3410),
		pkcs11.NewAttribute(pkcs11.CKA_ID, keyID),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, "gost-sign-key"),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
	}

	privTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_GOSTR3410),
		pkcs11.NewAttribute(pkcs11.CKA_ID, keyID),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, "gost-sign-key"),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
	}

	_, _, err = p.GenerateKeyPair(
		session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_GOSTR3410_KEY_PAIR_GEN, nil)},
		pubTemplate,
		privTemplate,
	)
	if err != nil {
		log.Fatal(err)
	}
	return nil
}

func GenerateRSAKeyPair() error {
	p := pkcs11.New("/Library/Aktiv Co/Rutoken ECP/rtpkcs11ecp.framework/Versions/2.18.1.0/rtpkcs11ecp")
	if p == nil {
		return fmt.Errorf("cannot load pkcs11 module")
	}
	defer p.Destroy()

	if err := p.Initialize(); err != nil {
		return fmt.Errorf("initialize failed: %w", err)
	}
	defer func() {
		err := p.Finalize()
		if err != nil {
			fmt.Printf("Failed to finalize PKCS11 instance: %v\n", err)
		}
	}()
	slots, err := p.GetSlotList(true)
	if err != nil {
		return fmt.Errorf("get slot list failed: %w", err)
	}
	if len(slots) == 0 {
		return fmt.Errorf("no slots found")
	}
	slot := slots[0]
	session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("open session failed: %w", err)
	}
	defer func() {
		err = p.CloseSession(session)
		if err != nil {
			fmt.Printf("Failed to close session: %v\n", err)
		}
	}()

	err = p.Login(session, pkcs11.CKU_USER, "12345678")
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}

	keyID := []byte{1}

	pubTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_MODULUS_BITS, 2048),
		pkcs11.NewAttribute(pkcs11.CKA_PUBLIC_EXPONENT, []byte{1, 0, 1}),
		pkcs11.NewAttribute(pkcs11.CKA_ID, keyID),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, "rsa-sign-key"),
		pkcs11.NewAttribute(pkcs11.CKA_VERIFY, true),
	}

	privTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA),
		pkcs11.NewAttribute(pkcs11.CKA_ID, keyID),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, "rsa-sign-key"),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
	}

	_, _, err = p.GenerateKeyPair(
		session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, nil)},
		pubTemplate,
		privTemplate,
	)
	if err != nil {
		log.Fatal(err)
	}
	return nil
}
