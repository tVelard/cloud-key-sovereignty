// TP4 - HYOE (Hold Your Own Encryption) : chiffrement côté client S3 avec une clé qui ne quitte jamais
// notre machine, via l'Amazon S3 Encryption Client Go v3 et un Cryptographic Materials Manager maison.
//
// Lancement : ./run_all.sh 4 (voir README.md). Même LocalStack que les TP1 et TP3.
// Le programme est relançable : les buckets existants sont réutilisés.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/aws/amazon-s3-encryption-client-go/v3/client"
	"github.com/aws/amazon-s3-encryption-client-go/v3/materials"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const (
	endpoint    = "http://localstack:4566"
	bucket      = "my-bucket"
	bucketNoSSE = "my-bucket-nosse"
	keyFile     = "hyoe_key.bin"
	plainFile   = "thomas_velard.txt"
)

var ctx = context.Background()

// check arrête le programme sur toute erreur inattendue.
func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// Partie 2 : client S3 classique

// NewS3Client crée un client S3 pointant vers LocalStack (identifiants factices).
func NewS3Client() *s3.Client {
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion("us-east-1"),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("test", "test", "")),
	)
	check(err)
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true // LocalStack : pas de sous-domaine par bucket
	})
}

// CreateBucket (Q1) crée le bucket, ou le réutilise s'il existe déjà.
func CreateBucket(c *s3.Client, bucketName string) {
	_, err := c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucketName)})
	var owned *types.BucketAlreadyOwnedByYou
	if errors.As(err, &owned) {
		fmt.Printf("Bucket %s déjà présent\n", bucketName)
		return
	}
	check(err)
	fmt.Printf("Bucket %s créé\n", bucketName)
}

// ListBucketFiles (Q2) affiche chaque bucket et ses objets.
func ListBucketFiles(c *s3.Client) {
	buckets, err := c.ListBuckets(ctx, &s3.ListBucketsInput{})
	check(err)
	for _, b := range buckets.Buckets {
		fmt.Printf("- %s\n", *b.Name)
		objs, err := c.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: b.Name})
		check(err)
		for _, o := range objs.Contents {
			fmt.Printf("    %s (%d octets)\n", *o.Key, *o.Size)
		}
	}
}

// UploadFile (Q3) envoie src dans bucketName sous le nom dest, sans chiffrement côté client.
func UploadFile(c *s3.Client, bucketName, src, dest string) {
	f, err := os.Open(src)
	check(err)
	defer f.Close()
	out, err := c.PutObject(ctx, &s3.PutObjectInput{Bucket: &bucketName, Key: &dest, Body: f})
	check(err)
	fmt.Printf("Upload %s -> s3://%s/%s : ETag=%s ServerSideEncryption=%q\n",
		src, bucketName, dest, aws.ToString(out.ETag), out.ServerSideEncryption)
}

// PrintMetadata (Q3, Q7) affiche les métadonnées de l'objet, dont le chiffrement et les x-amz-meta-*.
func PrintMetadata(c *s3.Client, bucketName, key string) {
	h, err := c.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &bucketName, Key: &key})
	check(err)
	fmt.Printf("Métadonnées de s3://%s/%s :\n", bucketName, key)
	fmt.Printf("    ContentType=%s ContentLength=%d ETag=%s\n",
		aws.ToString(h.ContentType), aws.ToInt64(h.ContentLength), aws.ToString(h.ETag))
	fmt.Printf("    ServerSideEncryption=%q SSEKMSKeyId=%q\n", h.ServerSideEncryption, aws.ToString(h.SSEKMSKeyId))
	for k, v := range h.Metadata {
		fmt.Printf("    x-amz-meta-%s=%s\n", k, v)
	}
}

// DownloadFile (Q4) télécharge l'objet src dans le fichier local dest.
func DownloadFile(c *s3.Client, bucketName, src, dest string) {
	out, err := c.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucketName, Key: &src})
	check(err)
	defer out.Body.Close()
	data, err := io.ReadAll(out.Body)
	check(err)
	check(os.WriteFile(dest, data, 0o644))
}

// PrintBucketEncryption (Q5, Q8) affiche la règle de chiffrement par défaut du bucket.
func PrintBucketEncryption(c *s3.Client, bucketName string) {
	out, err := c.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: &bucketName})
	if err != nil {
		fmt.Printf("Chiffrement par défaut de %s : aucun (%v)\n", bucketName, err)
		return
	}
	for _, r := range out.ServerSideEncryptionConfiguration.Rules {
		d := r.ApplyServerSideEncryptionByDefault
		fmt.Printf("Chiffrement par défaut de %s : SSEAlgorithm=%s KMSMasterKeyID=%q BucketKeyEnabled=%v\n",
			bucketName, d.SSEAlgorithm, aws.ToString(d.KMSMasterKeyID), aws.ToBool(r.BucketKeyEnabled))
	}
}

// Partie 3 : chiffrement côté client

// CustomCMM (Q2) fournit au client de chiffrement notre clé locale. Sans état : la clé est relue à chaque appel.
type CustomCMM struct {
}

func NewCustomCMM() *CustomCMM {
	return &CustomCMM{}
}

// GenerateNonce (Q3) tire un nonce de 96 bits, la taille recommandée pour AES-GCM.
func GenerateNonce() []byte {
	nonce := make([]byte, 12)
	_, err := rand.Read(nonce)
	check(err)
	return nonce
}

// GenerateKey (Q4) génère une clé aléatoire de 32 octets et l'écrit dans le fichier path.
func GenerateKey(path string) {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	check(err)
	check(os.WriteFile(path, key, 0o600))
	fmt.Printf("Clé de 32 octets générée dans %s\n", path)
}

// loadKey relit la clé locale et vérifie qu'elle fait 32 octets (AES-256).
func loadKey() ([]byte, error) {
	key, err := os.ReadFile(keyFile)
	if err == nil && len(key) != 32 {
		err = fmt.Errorf("%s : %d octets au lieu de 32", keyFile, len(key))
	}
	return key, err
}

// GetEncryptionMaterials (Q5) : matériel pour chiffrer un objet, avec un nonce neuf à chaque appel.
func (ccm *CustomCMM) GetEncryptionMaterials(ctx context.Context, matDesc materials.MaterialDescription) (*materials.CryptographicMaterials, error) {
	key, err := loadKey()
	if err != nil {
		return nil, err
	}
	return &materials.CryptographicMaterials{
		Key:                 key,
		IV:                  GenerateNonce(),
		CEKAlgorithm:        "AES/GCM/NoPadding",
		TagLength:           materials.GcmTagSizeBits,
		KeyringAlgorithm:    "custom-local-key", // obligatoire, voir REPONSES.md (3.5)
		MaterialDescription: matDesc,
	}, nil
}

// DecryptMaterials (Q6) : matériel pour déchiffrer, reconstruit à partir des métadonnées de l'objet.
func (ccm *CustomCMM) DecryptMaterials(ctx context.Context, req materials.DecryptMaterialsRequest) (*materials.CryptographicMaterials, error) {
	key, err := loadKey()
	if err != nil {
		return nil, err
	}
	matDesc := materials.MaterialDescription{}
	if err := matDesc.DecodeDescription([]byte(req.MatDesc)); err != nil {
		return nil, err
	}
	return &materials.CryptographicMaterials{
		Key:                 key,
		IV:                  req.Iv,
		CEKAlgorithm:        req.CekAlg,
		TagLength:           req.TagLength,
		KeyringAlgorithm:    req.KeyringAlg,
		MaterialDescription: matDesc,
	}, nil
}

// main déroule le TP dans l'ordre des questions.
func main() {
	c := NewS3Client()

	fmt.Println("===== Partie 2 =====")
	fmt.Println("--- Q1 ---")
	CreateBucket(c, bucket)
	fmt.Println("--- Q2 ---")
	ListBucketFiles(c)

	fmt.Println("--- Q3 ---")
	check(os.WriteFile(plainFile, []byte("Thomas Velard\n"), 0o644))
	UploadFile(c, bucket, plainFile, plainFile)
	PrintMetadata(c, bucket, plainFile)

	fmt.Println("--- Q4 ---")
	DownloadFile(c, bucket, plainFile, "thomas_velard_telecharge.txt")
	got, _ := os.ReadFile("thomas_velard_telecharge.txt")
	orig, _ := os.ReadFile(plainFile)
	if !bytes.Equal(got, orig) {
		log.Fatal("fichier téléchargé différent de l'original")
	}
	fmt.Printf("thomas_velard_telecharge.txt = %q (identique à l'original)\n", got)

	fmt.Println("--- Q5 ---")
	PrintBucketEncryption(c, bucket)

	fmt.Println("===== Partie 3 =====")
	fmt.Println("--- Q3 ---")
	fmt.Printf("Nonce : %x\n", GenerateNonce())
	fmt.Println("--- Q4 ---")
	GenerateKey(keyFile)

	fmt.Println("--- Q7 ---")
	ec, err := client.New(c, NewCustomCMM())
	check(err)
	const encKey = "thomas_velard_hyoe.txt"
	f, err := os.Open(plainFile)
	check(err)
	_, err = ec.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(encKey), Body: f})
	f.Close()
	check(err)
	fmt.Printf("Upload chiffré côté client -> s3://%s/%s\n", bucket, encKey)
	PrintMetadata(c, bucket, encKey)

	DownloadFile(c, bucket, encKey, "thomas_velard_hyoe_brut.bin")
	raw, _ := os.ReadFile("thomas_velard_hyoe_brut.bin")
	fmt.Printf("Vu par le client S3 classique (%d octets) : %x\n", len(raw), raw)

	out, err := ec.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(encKey)})
	check(err)
	dec, err := io.ReadAll(out.Body)
	out.Body.Close()
	check(err)
	if !bytes.Equal(dec, orig) {
		log.Fatal("déchiffrement différent de l'original")
	}
	check(os.WriteFile("thomas_velard_hyoe_dechiffre.txt", dec, 0o644))
	fmt.Printf("Vu par le client de chiffrement : %q (identique à l'original)\n", dec)

	fmt.Println("--- Q8 ---")
	CreateBucket(c, bucketNoSSE)
	PrintBucketEncryption(c, bucketNoSSE)
	_, err = c.DeleteBucketEncryption(ctx, &s3.DeleteBucketEncryptionInput{Bucket: aws.String(bucketNoSSE)})
	check(err)
	fmt.Println("DeleteBucketEncryption OK")
	PrintBucketEncryption(c, bucketNoSSE)
	f, err = os.Open(plainFile)
	check(err)
	_, err = ec.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucketNoSSE), Key: aws.String(encKey), Body: f})
	f.Close()
	check(err)
	PrintMetadata(c, bucketNoSSE, encKey)
}
