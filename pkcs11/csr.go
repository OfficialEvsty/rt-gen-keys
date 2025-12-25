package pcks11

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"github.com/miekg/pkcs11"
	"io"
)

type Pkcs11Signer struct {
	p       *pkcs11.Ctx
	session pkcs11.SessionHandle
	privKey pkcs11.ObjectHandle
	pubKey  *rsa.PublicKey
}

func NewSigner(
	pctx *pkcs11.Ctx,
	s pkcs11.SessionHandle,
	priv pkcs11.ObjectHandle,
	pub *rsa.PublicKey,
) *Pkcs11Signer {
	return &Pkcs11Signer{
		p:       pctx,
		session: s,
		privKey: priv,
		pubKey:  pub,
	}
}

func OpenSession(pin string) (*pkcs11.Ctx, *pkcs11.SessionHandle, error) {
	p := pkcs11.New("/Library/Aktiv Co/Rutoken ECP/rtpkcs11ecp.framework/Versions/2.18.1.0/rtpkcs11ecp")
	if p == nil {
		return nil, nil, fmt.Errorf("cannot load pkcs11 module")
	}

	if err := p.Initialize(); err != nil {
		return nil, nil, fmt.Errorf("initialize failed: %w", err)
	}

	slots, err := p.GetSlotList(true)
	if err != nil {
		return nil, nil, fmt.Errorf("get slot list failed: %w", err)
	}
	if len(slots) == 0 {
		return nil, nil, fmt.Errorf("no slots found")
	}
	slot := slots[0]
	session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return nil, nil, fmt.Errorf("open session failed: %w", err)
	}

	err = p.Login(session, pkcs11.CKU_USER, pin)
	if err != nil {
		return nil, nil, fmt.Errorf("login failed: %w", err)
	}
	return p, &session, nil
}

func (s *Pkcs11Signer) Public() crypto.PublicKey {
	return s.pubKey
}

func findPublicKeyHandle(p *pkcs11.Ctx, session pkcs11.SessionHandle, label string) (pkcs11.ObjectHandle, error) {
	// Определяем шаблон поиска
	template := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PUBLIC_KEY),
	}

	if label != "" {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, label))
	}

	// Инициализация поиска
	if err := p.FindObjectsInit(session, template); err != nil {
		return 0, fmt.Errorf("FindObjectsInit failed: %w", err)
	}
	defer p.FindObjectsFinal(session)

	// Найти первый объект
	objs, _, err := p.FindObjects(session, 1)
	if err != nil {
		return 0, fmt.Errorf("FindObjects failed: %w", err)
	}

	if len(objs) == 0 {
		return 0, fmt.Errorf("public key not found")
	}

	return objs[0], nil
}

func (s *Pkcs11Signer) PublicKey(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, label string) (pkcs11.ObjectHandle, error) {
	return findPublicKeyHandle(ctx, session, label)
}

func (s *Pkcs11Signer) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	//digestMech := pkcs11.NewMechanism(pkcs11.CKM_SHA256, nil)
	//err := s.p.DigestInit(s.session, []*pkcs11.Mechanism{digestMech})
	//if err != nil {
	//	return nil, fmt.Errorf("digest init failed: %w", err)
	//}
	//err = s.p.DigestUpdate(s.session, raw)
	//if err != nil {
	//	return nil, fmt.Errorf("digest update failed: %w", err)
	//}
	//hashed, err := s.p.DigestFinal(s.session)
	//if err != nil {
	//	return nil, fmt.Errorf("digest final failed: %w", err)
	//}
	var sha256DigestInfoPrefix = []byte{
		0x30, 0x31,
		0x30, 0x0d,
		0x06, 0x09,
		0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
		0x05, 0x00,
		0x04, 0x20,
	}

	di := append(sha256DigestInfoPrefix, digest...)

	mech := pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)

	err := s.p.SignInit(
		s.session,
		[]*pkcs11.Mechanism{mech},
		s.privKey,
	)
	if err != nil {
		return nil, err
	}
	sign, err := s.p.Sign(s.session, di)
	if err != nil {
		return nil, err
	}
	//verifyMech := pkcs11.NewMechanism(pkcs11.CKM_RSA_PKCS, nil)
	//publicKeyHandle, err := s.PublicKey(s.p, s.session, "rsa-sign-key")
	//if err != nil {
	//	return nil, err
	//}
	//err = s.p.VerifyInit(s.session, []*pkcs11.Mechanism{verifyMech}, publicKeyHandle)
	//if err != nil {
	//	return nil, err
	//}
	//err = s.p.Verify(s.session, digest, sign)
	//if err != nil {
	//	return nil, err
	//}
	//println("signature correct")
	return sign, nil
}

func CSR(signer *Pkcs11Signer) ([]byte, error) {
	// mock-данные
	template := x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   "rutoken.ru",
			Organization: []string{"Aktiv-company"},
			Country:      []string{"RU"},
		},
		SignatureAlgorithm: x509.SHA256WithRSA,
	}

	//h := sha256.Sum256([]byte("test"))
	//
	//sig, err := signer.Sign(rand.Reader, h[:], crypto.SHA256)
	//if err != nil {
	//	panic(err)
	//}
	//fmt.Printf("%x\n", sig)
	//err = rsa.VerifyPKCS1v15(
	//	signer.Public().(*rsa.PublicKey),
	//	crypto.SHA256,
	//	h[:],
	//	sig,
	//)
	//if err != nil {
	//	println(err.Error())
	//	panic("SIGNATURE INVALID")
	//}

	cert, err := x509.CreateCertificateRequest(rand.Reader, &template, signer)
	if err != nil {
		return nil, err
	}
	return cert, nil
}
