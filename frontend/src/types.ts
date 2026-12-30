export type AccessKey = {
  id: string
  status: 'Active' | 'Inactive'
  created: string
}

export type IamUser = {
  name: string
  arn: string
  created: string
  access_keys: AccessKey[]
  inline_policies: string[]
}

export type PublicAccessBlock = {
  BlockPublicAcls?: boolean
  IgnorePublicAcls?: boolean
  BlockPublicPolicy?: boolean
  RestrictPublicBuckets?: boolean
  missing?: boolean
}

export type S3Bucket = {
  name: string
  public_access_block: PublicAccessBlock
  has_bucket_policy: boolean
}

export type LabContainer = {
  name: string
  status: string
}

export type LabState = {
  lab_network: string
  emulator: { image: string; edition: string }
  iam: { users: IamUser[]; error?: string }
  s3: { buckets: S3Bucket[]; error?: string }
  containers: { available: boolean; containers: LabContainer[]; error?: string }
  missions: unknown[]
  evidence: unknown[]
}
