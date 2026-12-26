from __future__ import annotations

import io
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from typing import NamedTuple, Sequence
from zipfile import BadZipFile

import numpy as np
import torch
from torch import Tensor, nn
from torch.nn import functional as F

from ..features import encode, vocab, windows
from ..features.weights import window_weight
from . import base

SCORES = ("mean_reconstruction", "max_reconstruction")
GROUPS = ("token", *(name for name, _ in encode.CATEGORICAL), "numeric")
TOKEN_EMBEDDING, CATEGORY_EMBEDDING = 16, 4
HIDDEN, LATENT = 64, 32
WEIGHTS_FILE = "weights.npz"

@dataclass(frozen=True)
class Training:
    batch_size: int = 32
    learning_rate: float = 0.001
    max_epochs: int = 50
    patience: int = 5

@contextmanager
def cpu_runtime():
    previous = torch.get_num_threads()
    if previous != 1:
        torch.set_num_threads(1)
    try:
        yield
    finally:
        if previous != 1:
            torch.set_num_threads(previous)

class Batch(NamedTuple):
    ids: Tensor
    cats: Tensor
    nums: Tensor
    mask: Tensor

    @classmethod
    def from_windows(cls, items: Sequence[windows.Windows]) -> Batch:
        return cls(*(torch.from_numpy(np.concatenate([getattr(w, field) for w in items]))
                     for field in cls._fields))

    def take(self, index: slice | Tensor) -> Batch:
        return Batch(*(tensor[index] for tensor in self))

def session_windows(enc: encode.Encoded, voc: vocab.Vocabulary) -> windows.Windows:
    return windows.make(voc.ids(enc.tokens), enc.cats, enc.nums)

def window_weights(lengths: Sequence[int], session_weights: Sequence[float]) -> Tensor:
    return torch.tensor([window_weight(weight, n) for n, weight in zip(lengths, session_weights, strict=True)
                         for _ in range(n)], dtype=torch.float32)

class LstmAE(nn.Module):
    def __init__(self, vocab_size: int):
        super().__init__()
        self.vocab_size = vocab_size
        category_sizes = [len(values) + 1 for _, values in encode.CATEGORICAL]
        self.token_embedding = nn.Embedding(vocab_size, TOKEN_EMBEDDING, padding_idx=0)
        self.category_embeddings = nn.ModuleList(
            nn.Embedding(size, CATEGORY_EMBEDDING, padding_idx=0) for size in category_sizes)
        input_size = TOKEN_EMBEDDING + len(category_sizes) * CATEGORY_EMBEDDING + len(encode.NUMERIC)
        self.encoder = nn.LSTM(input_size, HIDDEN, batch_first=True)
        self.project = nn.Linear(HIDDEN, LATENT)
        self.decoder = nn.LSTM(LATENT, HIDDEN, batch_first=True)
        self.token_head = nn.Linear(HIDDEN, vocab_size)
        self.category_heads = nn.ModuleList(nn.Linear(HIDDEN, size) for size in category_sizes)
        self.numeric_head = nn.Linear(HIDDEN, len(encode.NUMERIC))

    def latent(self, batch: Batch) -> Tensor:
        token_inputs = self.token_embedding(batch.ids.masked_fill(~batch.mask, 0))
        cats = batch.cats.masked_fill(~batch.mask.unsqueeze(-1), 0)
        category_inputs = [embedding(cats[..., i]) for i, embedding in enumerate(self.category_embeddings)]
        nums = batch.nums.masked_fill(~batch.mask.unsqueeze(-1), 0)
        states, _ = self.encoder(torch.cat([token_inputs, *category_inputs, nums], dim=-1))
        last = states[torch.arange(len(states)), batch.mask.sum(dim=1) - 1]
        return self.project(last)

    def forward(self, batch: Batch) -> tuple[Tensor, list[Tensor], Tensor]:
        repeated = self.latent(batch).unsqueeze(1).expand(-1, batch.mask.shape[1], -1)
        states, _ = self.decoder(repeated)
        return self.token_head(states), [head(states) for head in self.category_heads], self.numeric_head(states)

    def contributions(self, batch: Batch) -> Tensor:
        token, categorical, numeric = self(batch)
        mask = batch.mask
        parts = [F.cross_entropy(token[mask], batch.ids[mask], reduction="none")]
        parts.extend(F.cross_entropy(logits[mask], batch.cats[..., i][mask], reduction="none")
                     for i, logits in enumerate(categorical))
        parts.append((numeric[mask] - batch.nums[mask]).square().mean(dim=-1))
        result = token.new_zeros((*mask.shape, len(GROUPS)))
        result[mask] = torch.stack(parts, dim=-1) / len(GROUPS)
        return result

    @torch.inference_mode()
    def score(self, enc: encode.Encoded, voc: vocab.Vocabulary) -> base.Scored:
        inputs = session_windows(enc, voc)
        if not len(inputs):
            empty = base.empty(SCORES)
            return base.Scored(empty.session, empty.windows, empty.starts, ())
        batch = Batch.from_windows([inputs])
        with cpu_runtime():
            parts = self.contributions(batch)
            return score_windows(inputs.starts, batch.mask, parts)

    def metadata(self, voc: vocab.Vocabulary) -> dict:
        return {"format": 1, "vocab_sha256": voc.sha256(), "vocab_size": self.vocab_size,
                "hidden_size": HIDDEN, "latent_size": LATENT, "token_embedding": TOKEN_EMBEDDING,
                "category_embedding": CATEGORY_EMBEDDING, "groups": list(GROUPS)}

    def weights_bytes(self) -> bytes:
        out = io.BytesIO()
        arrays = {name: tensor.detach().numpy() for name, tensor in sorted(self.state_dict().items())}
        np.savez(out, allow_pickle=False, **arrays)
        return out.getvalue()

    @classmethod
    def load(cls, metadata: dict, payload: bytes, voc: vocab.Vocabulary) -> LstmAE:
        with torch.random.fork_rng(devices=[]):
            model = cls(len(voc))
        if metadata != model.metadata(voc):
            raise ValueError("параметры или словарь LSTM-AE не совпадают")
        expected = model.state_dict()
        try:
            with np.load(io.BytesIO(payload), allow_pickle=False) as arrays:
                if sorted(arrays.files) != sorted(expected):
                    raise ValueError("неполный или неизвестный набор тензоров LSTM-AE")
                state = {}
                for name, target in expected.items():
                    array = arrays[name]
                    if array.shape != target.shape or array.dtype != np.float32 or not np.isfinite(array).all():
                        raise ValueError(f"неподходящий тензор LSTM-AE: {name}")
                    state[name] = torch.from_numpy(array)
        except (AttributeError, BadZipFile, OSError, TypeError) as exc:
            raise ValueError("не читается архив весов LSTM-AE") from exc
        model.load_state_dict(state)
        return model.eval()

def score_windows(starts: tuple[int, ...], mask: Tensor, parts: Tensor) -> base.Scored:
    means = parts.sum(dim=1) / mask.sum(dim=1, keepdim=True)
    indices = parts.sum(dim=-1).masked_fill(~mask, -torch.inf).argmax(dim=1)
    peaks = parts[torch.arange(len(starts)), indices]
    scores = {name: tuple(values.sum(dim=-1).tolist()) for name, values in zip(SCORES, (means, peaks), strict=True)}
    details = tuple(base.WindowExplanation(start, start + index, {
        SCORES[0]: dict(zip(GROUPS, mean, strict=True)),
        SCORES[1]: dict(zip(GROUPS, peak, strict=True)),
    }) for start, index, mean, peak in zip(starts, indices.tolist(), means.tolist(), peaks.tolist(), strict=True))
    return base.Scored({name: max(values) for name, values in scores.items()}, scores, starts, details)

def window_losses(model: LstmAE, batch: Batch) -> Tensor:
    return model.contributions(batch).sum(dim=(1, 2)) / batch.mask.sum(dim=1)

def fit(train: Sequence[windows.Windows], validation: Sequence[windows.Windows], session_weights: Sequence[float],
        vocab_size: int, seed: int, options: Training | None = None) -> tuple[LstmAE, dict]:
    options = options or Training()
    train_lengths = [len(w) for w in train]
    val_lengths = [len(w) for w in validation]
    if not any(train_lengths) or not any(val_lengths):
        raise ValueError("LSTM-AE нужны непустые train и validation")
    train_batch = Batch.from_windows(train)
    val_batch = Batch.from_windows(validation)
    train_weights = window_weights(train_lengths, session_weights)
    train_weights /= train_weights.mean()
    val_weights = window_weights(val_lengths, [1.0] * len(validation))
    n_val = sum(n > 0 for n in val_lengths)

    with cpu_runtime(), torch.random.fork_rng(devices=[]):
        torch.random.default_generator.manual_seed(seed)
        shuffle = torch.Generator().manual_seed(seed)
        model = LstmAE(vocab_size)
        optimizer = torch.optim.Adam(model.parameters(), lr=options.learning_rate)
        best_state, best_loss, best_epoch = None, float("inf"), 0
        for epoch in range(1, options.max_epochs + 1):
            model.train()
            for index in torch.randperm(len(train_weights), generator=shuffle).split(options.batch_size):
                optimizer.zero_grad()
                losses = window_losses(model, train_batch.take(index))
                loss = (losses * train_weights[index]).sum() / options.batch_size
                loss.backward()
                optimizer.step()
            model.eval()
            with torch.inference_mode():
                val_losses = torch.cat([window_losses(model, val_batch.take(slice(i, i + options.batch_size)))
                                        for i in range(0, len(val_weights), options.batch_size)])
                loss = torch.dot(val_losses, val_weights).item() / n_val
            if not np.isfinite(loss):
                raise ValueError("ошибка LSTM-AE на validation не конечна")
            if loss < best_loss:
                best_state = {name: weight.clone() for name, weight in model.state_dict().items()}
                best_loss, best_epoch = loss, epoch
            if epoch - best_epoch >= options.patience:
                break
        model.load_state_dict(best_state)
    return model, {"training": {**asdict(options), "optimizer": "Adam", "cpu_threads": 1},
                   "best_epoch": best_epoch, "epochs": epoch, "validation_loss": best_loss}
