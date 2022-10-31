# 1 简介

multi-party-sig-cmp是一款基于golang语言实现的MPC多签协议库，主要实现了ECDSA的分布式秘钥生成和签名。本库包含CMP、FROST、Doerner 3个MPC协议，
并以生产化标准对CMP协议进行了测试和调优，包括以下5个子协议：
- 秘钥生成(Key Generation): 基于GG18协议，以分布式去信任化的方式为每个参与方生成私钥分片
- 秘钥更新(Key Refresh): 基于上述秘钥生成协议改造，在保证总体公共公私钥不变的情况下更新各个参与方的私钥分片
- 签名(Sign): 任意大于门限的参与方都可以使用自己的私钥来构造有效签名
- 预签名(Presign): 基于GG20协议，在不引入待签名消息的情况下走完大部分的签名流程，为签名提前做好准备
- 预签名应用(Presign Online): 利于预签名的结果，结合签名消息，生成最终签名

本协议库包含以下特性：

- 本库主要优化的CMP协议，支持任意`T-N`的门限签名协议，
    - `N`为总的参与方数目
    - 门限值`T`的含义为最大可容忍作恶方的数量
    - 每次参与签名的诚实参与方至少为`T+1`
- 支持BIP-32 秘钥派生协议，但只支持未强化的秘钥派生(unhardened derivation)
- 使用常量时间复杂度的密码学计算库
- 加入了大量并行处理

# 2 基础架构

此算法协议库包含了基础的密码学组件、各协议组件以及将算法协议封装组合起来的Handler框架，包括密码学基础库(大整数运算、模运算、椭圆曲线运算)、MPC协议库(CMP、FROST、Doerner)、协议运行框架等

<img src="https://user-images.githubusercontent.com/8242525/198974741-0c4ac0bc-f5b6-4196-a87d-54d9c3c4d14f.png" width=70% height=70% />

另外需要注意的是算法库不包含网络通信功能，但保留了算法框架与网络通信的调用接口，需要应用方自己实现参与方的网络通信功能。

# 3 用法

下面对本算法库的主要协议CMP做用法介绍，包含了CMP协议所需的输入数据、输出结果等

## 3.1 核心数据结构
核心数据结构包括算法运行所需的必要组件

- `party.ID`: 每个参与方的ID，需要提前定义，以字符串的形式表示，并要确保每个参与方的ID不同，此外后期还会参与运算
- `curve.Curve`: 代表加密运算所用到的椭圆曲线群，目前只支持'secp256k1',即代码中的 `curve.Secp256k1`
- `cmp.Config`: 它表示了每个参与方的秘钥，包含Paillier私钥、ElGamal私钥，签名用ECDSA私钥分片、以及所有参与方的Paillier公钥、ElGamal公钥、ECDSA公钥分片和Pedersen公开参数，即秘钥生成协议的输出结果。
```go
// Config contains all necessary cryptographic keys necessary to generate a signature.
// It also represents the `SSID` after having performed a keygen/refresh operation.
// where SSID = (𝔾, t, n, P₁, …, Pₙ, (X₁, Y₁, N₁, s₁, t₁), …, (Xₙ, Yₙ, Nₙ, sₙ, tₙ)).
//
// To unmarshal this struct, EmptyConfig should be called first with a specific group,
// before using cbor.Unmarshal with that struct.
type Config struct {
	// Group returns the Elliptic Curve Group associated with this config.
	Group curve.Curve
	// ID is the identifier of the party this Config belongs to.
	ID party.ID
	// Threshold is the integer t which defines the maximum number of corruptions tolerated for this config.
	// Threshold + 1 is the minimum number of parties' shares required to reconstruct the secret/sign a message.
	Threshold int
	// ECDSA is this party's share xᵢ of the secret ECDSA x.
	ECDSA curve.Scalar
	// ElGamal is this party's yᵢ used for ElGamal.
	ElGamal curve.Scalar
	// Paillier is this party's Paillier decryption key.
	Paillier *paillier.SecretKey
	// RID is a 32 byte random identifier generated for this config
	RID types.RID
	// ChainKey is the chaining key value associated with this public key
	ChainKey types.RID
	// Public maps party.ID to public. It contains all public information associated to a party.
	Public map[party.ID]*Public
}

// Public holds public information for a party.
type Public struct {
	// ECDSA public key share
	ECDSA curve.Point
	// ElGamal is this party's public key for ElGamal encryption.
	ElGamal curve.Point
	// Paillier is this party's public Paillier key.
	Paillier *paillier.PublicKey
	// Pedersen is this party's public Pedersen parameters.
	Pedersen *pedersen.Parameters
}
```
- `ecdsa.Signature`: 表示了最终的签名结果，包含椭圆曲线随机点`R`和标量`s`
```go
type Signature struct {
	R curve.Point
	S curve.Scalar
}
```
- `ecdsa.PreSignature`: 代表了预签名的结果，可以用于后续签名流程，包含椭圆曲线随机点`R`和用于后续签名和验证的信息。
```go
type PreSignature struct {
	// ID is a random identifier for this specific presignature.
	ID types.RID
	// R = δ⁻¹⋅Γ = δ⁻¹⋅(∑ⱼ Γⱼ) = (∑ⱼδ⁻¹γⱼ)⋅G = k⁻¹⋅G
	R curve.Point
	// RBar[j] = δ⁻¹⋅Δⱼ = (δ⁻¹kⱼ)⋅Γ = (k⁻¹kⱼ)⋅G
	RBar *party.PointMap
	// S[j] = χⱼ⋅R
	S *party.PointMap
	// KShare = kᵢ
	KShare curve.Scalar
	// ChiShare = χᵢ
	ChiShare curve.Scalar
}
```
- `pool.Pool`: 用于并行执行的协程组件

## 3.2 CMP协议接口

|协议名称|协议启动接口|返回结果|描述|
|-|-|-|-|
|秘钥生成|`cmp.Keygen(group curve.Curve, selfID party.ID, participants []party.ID, threshold int, pl *pool.Pool)`|`*cmp.Config`|用于生成所有参与方用于签名的的ECDSA私钥分片|
|秘钥刷新|`cmp.Refresh(config *cmp.Config, pl *pool.Pool)`|`*cmp.Config`|用于在不改变总体公钥的情况下更新现有的ECDSA私钥分片|
|签名|`cmp.Sign(config *cmp.Config, signers []party.ID, messageHash []byte, pl *pool.Pool)`|`*ecdsa.Signature`|用ECDSA私钥分片对给定的`messageHash`进行签名|
|预签名|`cmp.Presign(config *cmp.Config, signers []party.ID, pl *pool.Pool)`|`*ecdsa.PreSignature`|用于产生与待签名消息无关的预签名分片|
|预签名应用|`cmp.PresignOnline(config *cmp.Config, preSignature *ecdsa.PreSignature, messageHash []byte, pl *pool.Pool)`|`*ecdsa.Signature`|用预签名分片对给定`messageHash`进行签名|

## 3.3 协议运行框架

本算法库使用一个统一的协议运行框架来调用，即`protocol.handler`, 接口定义如下：
```go
type Handler interface {
	// Result should return the result of running the protocol, or an error
	Result() (interface{}, error)
	// Listen returns a channel which will receive new messages
	Listen() <-chan *Message
	// Stop should abort the protocol execution.
	Stop()
	// CanAccept checks whether or not a message can be accepted at the current point in the protocol.
	CanAccept(msg *Message) bool
	// Accept advances the protocol execution after receiving a message.
	Accept(msg *Message)
}
```

该协议运行框架包括了算法流程中的消息传入与传出，以及最后结果的返回。用于CMP的`protocol.handler`实现类为`protocol.MultiHandler`，相关接口描述如下：

|协议运行框架接口|返回结果|描述|
|-|-|-|
|`func NewMultiHandler(create StartFunc, sessionID []byte)`|`*MultiHandler`|用于创建协议运行框架`protocol.MultiHandler`|
|`func (h *MultiHandler) Result()`|`interface{}`|用于返回协议最终执行结果|
|`func (h *MultiHandler) Listen()`|`<-chan *Message`|用于监听协议发送给其他参与方的消息|
|`func (h *MultiHandler) CanAccept(msg *Message)`|`bool`|用于判断当前消息是否被此参与方接收|
|`func (h *MultiHandler) Accept(msg *Message)`|无|用于将接收到消息传入到算法流程中|
|`func (h *MultiHandler) Stop()`|无|用于停止协议运行框架|

协议运行框架的调用示例如下：
```go
// Message handling loop
  for {
    select {

    // Message to be sent to other participants
    case msgOut, ok := <-handler.Listen():
      // a closed channel indicates that the protocol has finished executing
      if !ok {
        return
      }
      if msgOut.Broadcast {
        // TODO reliably broadcast
      }
      for _, id := range participants {
        if msgOut.IsFor(id) {
          // TODO send the message to `id`
        }
      }

    // Incoming message
    case msgIn := // TODO get message from network:
      if !handler.CanAccept(msg) {
        // basic header validation failed, the message may be intended for a different protocol execution.
        continue
      }
      handler.Accept(msgIn)
    }
  }
```

## 3.4 接入网络

从上面的示例中可以看出，用户唯一需要完成的就是网络相关的消息处理，即上面标有 `TODO` 的地方。网络模块需要有点对点传输以及可靠广播消息的功能。即如下接口：
```go
type Network interface {
	Send(id party.ID, msg *protocol.Message) 
    Receive(id party.ID) <-chan *protocol.Message
	Broadcast(msg *protocol.Message)
}
```
最后的示例如下：
```go
func runCMP(selfID party.ID, network *Network) {
    handler := protocol.NewMultiHandler(cmp.PROTOCOL, ...)
    // Message handling loop
    for {
        select {

        // Message to be sent to other participants
        case msgOut, ok := <-handler.Listen():
        // a closed channel indicates that the protocol has finished executing
        if !ok {
            return
        }
        if msgOut.Broadcast {
            network.Broadcast(msgOut)
        }
        for _, id := range participants {
            if msgOut.IsFor(id) {
                network.Send(msgOut)
            }
        }

        // Incoming message
        case msgIn := <-network.Receive(selfID)
            if !handler.CanAccept(msg) {
                // basic header validation failed, the message may be intended for a different protocol execution.
                continue
            }
            handler.Accept(msgIn)
        }
    }
}
```