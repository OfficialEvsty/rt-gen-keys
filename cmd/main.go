package main

import (
	"fmt"
	pcks11 "rutoken.ru/gen_keys/pkcs11"
)

func main() {
	keys, err := pcks11.GetKeys()
	if err != nil {
		panic(err)
	}
	for _, key := range keys {
		fmt.Println(key)
	}

	ctx, session, err := pcks11.OpenSession("12345678")
	if err != nil {
		panic(err)
	}
	defer ctx.Destroy()
	defer func() {
		err := ctx.Finalize()
		if err != nil {
			fmt.Printf("Failed to finalize PKCS11 instance: %v\n", err)
		}
	}()
	defer func() {
		err = ctx.CloseSession(*session)
		if err != nil {
			fmt.Printf("Failed to close session: %v\n", err)
		}
	}()
	keyLabel := "rsa-sign-key"
	priv, err := pcks11.GetPrivateHandleKey(ctx, *session, keyLabel)
	if err != nil {
		panic(err)
	}
	pub, err := pcks11.GetPublicKey(ctx, *session, keyLabel)
	if err != nil {
		panic(err)
	}
	signer := pcks11.NewSigner(ctx, *session, priv, pub)
	cert, err := pcks11.CSR(signer)
	if err != nil {
		panic(err)
	}
	fmt.Printf("СЕРТИФИКАТ:\n%x\n", cert)
	//fmt.Print(cert)
	//err := pcks11.GenerateGOSTKeyPair()
	//if err != nil {
	//	panic(err)
	//}
}
